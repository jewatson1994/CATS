"""Evaluate continuous Cyber conditions using digest-bound, retained scan evidence."""
from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import select

from .cyber_approval_evidence import DIGEST, _identity, _repository_identity
from .execution_summaries import payload_digest
from .models import DeploymentValidationRun, Execution, Service
from .release_validity import utc


SERVICE_KEYS = {
    'new_repositories': 'New image repositories',
    'new_images': 'New image digests',
    'new_containers': 'New containers',
    'new_dependencies': 'New dependencies',
    'new_privileges': 'Privilege and security context changes',
    'new_registries': 'New registries',
}
RULES = {
    'integrity': 'Approval and scan integrity',
    'critical': 'Critical vulnerabilities',
    'high': 'High vulnerabilities',
    'medium': 'Medium vulnerabilities',
    'low': 'Low vulnerabilities',
    'kev': 'Known exploited vulnerabilities',
    'epss': 'Highest EPSS probability',
    'scan_age': 'Scan age in days',
    'db_age': 'Scanner database age in days',
    'intel_age': 'KEV and EPSS intelligence age in days',
    'vex_age': 'VEX evidence age in days',
    'compliance': 'Current CATS compliance',
    'sbom': 'SBOM for every image',
    'coverage': 'Complete retained scan coverage',
    'configuration': 'Configuration findings',
    'deployment': 'Successful deployment validation',
    'signature': 'Verified CATS image publication signatures',
    **SERVICE_KEYS,
}
_RISK = {'critical', 'high', 'medium', 'low', 'kev', 'epss'}
_RELIEF = _RISK | {'configuration', 'compliance'}
_BINARY = {'integrity', 'compliance', 'sbom', 'coverage', 'deployment', 'signature'}
_DEFAULT = dict(action='off', threshold=0, grace_hours=0, recovery='automatic',
                poam=False, exception=False, vex=False)


def _integer(value, minimum, maximum, field):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f'{field} must be an integer from {minimum} to {maximum}.')


def normalize_policy(data):
    if not isinstance(data, dict) or set(data) - {'scope', 'rescan_days', 'rules'}:
        raise ValueError('Invalid continuous approval policy.')
    scope, interval, rules = data.get('scope', 'release'), data.get('rescan_days'), data.get('rules')
    if scope not in ('release', 'service') or not isinstance(rules, dict) or rules.keys() - RULES.keys():
        raise ValueError('Invalid approval scope or unknown policy condition.')
    if interval is not None:
        _integer(interval, 1, 365, 'Rescan interval')
    normalized = {}
    for key in RULES:
        spec = rules.get(key, {})
        if not isinstance(spec, dict) or spec.keys() - _DEFAULT.keys():
            raise ValueError(f'Invalid settings for {key}.')
        rule = {**_DEFAULT, 'threshold': 30 if key.endswith('_age') else 0,
                'action': 'deny' if key == 'integrity' else 'off', **spec}
        if rule['action'] not in ('off', 'deny', 'warn', 'review') or (
                rule['action'] == 'review' and key not in SERVICE_KEYS):
            raise ValueError(f'Invalid action for {key}.')
        if scope != 'service' and key in SERVICE_KEYS and rule['action'] != 'off':
            raise ValueError('Service change rules require service scope.')
        if rule['recovery'] not in ('automatic', 'manual'):
            raise ValueError(f'Invalid recovery for {key}.')
        _integer(rule['grace_hours'], 0, 8760, 'Grace period')
        if key in SERVICE_KEYS and rule['grace_hours']:
            raise ValueError('Service changes are checked once at admission and cannot have grace periods.')
        if key in SERVICE_KEYS:
            rule['recovery'] = 'automatic'
        if key == 'integrity' and (rule['action'] != 'deny' or rule['grace_hours']):
            raise ValueError('Integrity failures must deny immediately.')
        threshold = rule['threshold']
        if key == 'epss':
            if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
                raise ValueError('EPSS must be between zero and one.')
        elif key.endswith('_age'):
            _integer(threshold, 1, 3650, key)
        else:
            _integer(threshold, 0, 0 if key in _BINARY else 1_000_000, key)
        for option in ('exception', 'poam', 'vex'):
            allowed = _RISK if option == 'vex' else _RELIEF
            if type(rule[option]) is not bool or (rule[option] and key not in allowed):
                raise ValueError(f'Invalid {option} setting for {key}.')
        normalized[key] = rule
    return {'scope': scope, 'rescan_days': interval, 'rules': normalized}


def _builtin(thresholds, action):
    return normalize_policy({'rescan_days': 7, 'rules': {
        key: {'action': action, 'threshold': value} for key, value in thresholds.items()}})


_STANDARD = dict(critical=0, high=5, kev=0, scan_age=30, db_age=14, sbom=0, coverage=0)
BUILTINS = {
    'standard': _builtin(_STANDARD, 'deny'),
    'strict': _builtin(dict(_STANDARD, high=0, medium=10, low=100, epss=.5, scan_age=7,
                            db_age=7, intel_age=7, vex_age=30, compliance=0,
                            configuration=0, deployment=0, signature=0), 'deny'),
    'monitor': _builtin(_STANDARD, 'warn'),
}


def _artifacts(approval):
    inventory = set()
    for item in approval.snapshot['artifacts']:
        if item['kind'] == 'image':
            ref, pin = _identity(item['reference'], item['digest'])
            if (item['digest'] != pin or not item['reference'].endswith('@' + pin)
                    or item.get('archive_path') or item.get('resolve_at_publication')):
                raise ValueError('Release image is not pinned.')
            inventory.add(('image', _repository_identity(ref), pin))
        elif item['kind'] == 'chart':
            digest = item.get('tree_digest') or item['digest']
            if not DIGEST.fullmatch(digest):
                raise ValueError('Invalid retained chart digest.')
            inventory.add(('chart', item['name'], item['version'], digest))
        else:
            raise ValueError('Unknown release artifact.')
    if not inventory:
        raise ValueError('Empty release inventory.')
    return inventory


def identical_artifacts(a, b):
    try:
        return a.service_id == b.service_id and _artifacts(a) == _artifacts(b)
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def evaluate(db, approval, policy, now, *, baseline=None):
    rules = {key: spec for key, spec in normalize_policy(policy)['rules'].items() if spec['action'] != 'off'}
    try:
        return _evaluate(db, approval, rules, utc(now), baseline)
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return [dict(key=key, passed=False, actual='Unavailable',
                     detail='The retained release or scan evidence is invalid or incomplete.') for key in rules]


def _check(key, passed, actual, detail, **extra):
    return dict(key=key, passed=bool(passed), actual=actual, detail=detail, **extra)


def _age(key, rule, dates, now, detail, expiries=()):
    if not dates or any(d is None or d > now for d in dates):
        return _check(key, False, 'Unavailable', detail + ' Missing or future-dated evidence.')
    date = min(dates)
    end = min([date + timedelta(days=rule['threshold']), *expiries])
    return _check(key, now < end, (now - date).days, detail, deadline=end.isoformat())


def _inventory(raw):
    """Require explicit pins. A tag can only refer to one independently covered digest."""
    overview = raw.get('service_overview') or {}
    by_repo, pins, components = defaultdict(set), set(), set()
    unresolved = []
    for rows, sbom in ((overview.get('images', []), False), (overview.get('container_images', []), False),
                       (raw.get('sbom_images', []), False), (raw.get('sbom_components', []), True)):
        for row in rows:
            if isinstance(row, str):
                row = {'image': row}
            image = row.get('image') or row.get('reference') or row.get('image_reference')
            if not image and not sbom:
                image = row.get('name')
            if not image:
                if sbom:
                    continue
                raise ValueError('Missing image identity.')
            repo = _repository_identity(image)
            digest = row.get('image_digest') or row.get('digest')
            component = sbom and bool(row.get('name') or row.get('purl'))
            if not digest and '@' not in image:
                unresolved.append((repo, component))
                continue
            _, pin = _identity(image, digest)
            by_repo[repo].add(pin)
            pins.add((repo, pin))
            if component:
                components.add(pin)
    for repo, component in unresolved:
        if len(by_repo[repo]) != 1:
            raise ValueError('Ambiguous image evidence.')
        if component:
            components.update(by_repo[repo])
    for row in raw['findings']:
        image = row['image']
        digest = row.get('image_digest')
        if digest or '@' in image:
            _, pin = _identity(image, digest)
            if pin not in by_repo[_repository_identity(image)]:
                raise ValueError('Uncovered finding.')
        elif len(by_repo[_repository_identity(image)]) != 1:
            raise ValueError('Ambiguous finding.')
    return pins, components


def _valid_scan(execution, now):
    raw = execution.raw_payload
    return (execution.complete and raw.get('complete') is True
            and isinstance(raw.get('findings'), list)
            and not raw.get('skipped_images') and not raw.get('skipped_charts')
            and raw.get('scan_scope', execution.scan_scope) == execution.scan_scope
            and raw.get('execution_id', execution.execution_key) == execution.execution_key
            and utc(datetime.fromisoformat(raw['scanned_at'])) == utc(execution.scanned_at) <= now
            and (not execution.payload_digest or execution.payload_digest == payload_digest(raw)))


def _source(db, approval, now):
    from .cyber_approvals import digest
    snapshot = approval.snapshot
    source = db.get(Execution, approval.source_execution_id)
    if (not source or approval.variant != 'current_service' or snapshot.get('remediation')
            or source.service_id != approval.service_id or snapshot['service_id'] != approval.service_id
            or snapshot['source_execution_id'] != source.id
            or snapshot.get('source_version_id') != source.service_version_id
            or digest(snapshot) != approval.snapshot_digest
            or snapshot['source_payload_digest'] != payload_digest(source.raw_payload)
            or not _valid_scan(source, now)):
        raise ValueError('Approval evidence mismatch.')
    images = {(a[1], a[2]) for a in _artifacts(approval) if a[0] == 'image'}
    if not images or images != _inventory(source.raw_payload)[0]:
        raise ValueError('Scan and release inventory mismatch.')
    return source, images


def _gaps(raw):
    from .overview import normalize_overview
    gaps = normalize_overview(raw.get('service_overview') or {}, digest_resolver=None)['missing_evidence']
    return len(gaps) + len(raw.get('evidence_unavailable', []))


def _assessment(db, source, images, now):
    """Only a complete same-service rescan covering the whole release can replace its CVEs.

    Retain the approved configuration separately. A digest-pinned registry rescan
    cannot establish that the original deployment or its chart has changed.
    """
    if source.scan_scope != 'service':
        return source
    scans = select(Execution).where(
        Execution.service_id == source.service_id, Execution.scan_scope == 'service',
        Execution.complete.is_(True), Execution.scanned_at > source.scanned_at,
        Execution.scanned_at <= now).order_by(Execution.scanned_at.desc(), Execution.id.desc())
    for scan in db.scalars(scans.execution_options(yield_per=5)):
        raw = scan.raw_payload
        try:
            if _inventory(raw)[0] != images:
                continue
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
        if not scan.payload_digest or scan.payload_digest != payload_digest(raw):
            raise ValueError('Rescan evidence changed.')
        if not _valid_scan(scan, now) or _gaps(raw):
            continue
        if raw.get('fixable_only') != source.raw_payload.get('fixable_only'):
            continue
        if source.scanner_db_built_at and (not scan.scanner_db_built_at or
                utc(scan.scanner_db_built_at) < utc(source.scanner_db_built_at)):
            continue
        if scan.scanner_db_built_at and utc(scan.scanner_db_built_at) > utc(scan.scanned_at):
            continue
        return scan
    return source


def _relief(db, scan, rules, now):
    from .models import Finding, FindingObservation, PolicyFinding
    from .poam_compliance import approved_poams
    from .main import active_exception
    applicable = [rules[key] for key in rules.keys() & (_RISK | {'configuration'})]
    if not any(r['exception'] or r['poam'] for r in applicable):
        return {}, {}
    version = scan.service_version.version if scan.service_version else None
    plans = approved_poams(db, scan.service_id, now, version=version) if any(r['poam'] for r in applicable) else ({}, {})
    from sqlalchemy.orm import selectinload
    eligible = []
    for model, key, poams in ((Finding, 'cve', plans[0]), (PolicyFinding, 'identity_key', plans[1])):
        query = select(model).options(selectinload(model.exceptions)).where(
            model.service_id == scan.service_id, model.active.is_(True),
            model.episode_started <= scan.scanned_at)
        if model is Finding:
            query = query.join(FindingObservation).where(FindingObservation.execution_id == scan.id)
        else:
            query = query.where(PolicyFinding.last_seen == scan.scanned_at)
        modes = {}
        for finding in db.scalars(query).unique():
            exception = active_exception(finding, now)
            modes[getattr(finding, key)] = dict(
                poam=finding.id in poams,
                exception=bool(exception and utc(exception.starts_at) >= utc(finding.episode_started)))
        eligible.append(modes)
    return eligible


def _excluded(rule, relief):
    return any(rule[mode] and allowed for mode, allowed in relief.items())


def _compliant(db, scan, rule, now):
    from . import main
    from .service_evidence import current_execution
    service = db.get(Service, scan.service_id)
    if (scan.scan_scope != 'service' or service.current_version_id != scan.service_version_id
            or current_execution(db, service) != scan):
        return False
    config = dict(main.configuration_for_service(db, service))
    if not rule['poam']:
        config['approved_poams_compliant'] = 'false'
    view = main.service_view(service, now, config)
    if not rule['exception'] and (view['excepted'] or view['policy_excepted']):
        return False
    return view['compliant'] and not view['incomplete'] and view['last_execution'] == utc(scan.scanned_at)


def _intelligence(db, rows, rules, now):
    from . import policy_data
    from .container_intelligence import evaluate_container_batch, observation_identity
    from .models import FindingObservation
    from .native_vex import qualifies
    from .packaged_risk_intelligence import overlay_packaged_epss, overlay_packaged_kev
    from .risk_profiles import aware
    from .vex_intelligence import _item_cves
    from .vex_models import VexDocument

    checks = {}
    items = []
    for row in rows:
        # Evaluate the retained observation itself, never a mutable service-wide CVE projection.
        identity = observation_identity(FindingObservation(
            evidence=row.get('evidence') or {}, image_digest=row.get('image_digest'),
            installed_version=row.get('installed_version')))
        items.append(dict(cve=row['cve'], aliases=identity['aliases'], identity=identity, context=identity['context']))
    if rules.keys() & {'intel_age', 'kev', 'epss'}:
        identifiers = {cve for item in items for cve in _item_cves(item)}
        signals = policy_data.review_intelligence_snapshot(identifiers, now.isoformat())
        signals = overlay_packaged_epss(db, overlay_packaged_kev(db, signals, now), now)
        if 'intel_age' in rules:
            dates, expiries = [], []
            for feed, key in (('kev', 'date_released'), ('epss', 'score_date')):
                meta = signals[feed].get('metadata', {})
                date = meta.get(key) or meta.get('date')
                dates.append(aware(date) if date and signals[feed]['state'] == 'LOADED' else None)
                if meta.get('expires_at'):
                    expiries.append(aware(meta['expires_at']))
            checks['intel_age'] = _age('intel_age', rules['intel_age'], dates, now,
                                       'Oldest active KEV or EPSS catalog.', expiries)
        for item, row in zip(items, rows):
            values = [signals['findings'].get(cve, {}) for cve in _item_cves(item)]
            # A missing feed entry is unknown. An observed KEV can still establish risk.
            complete = not item['identity']['alias_overflow']
            row['kev'] = True if (row.get('kev') is True or any(v.get('kev') is True for v in values)) else (
                False if complete and all(v.get('kev') is False for v in values) else None)
            scores = [v.get('epss') for v in values]
            row['epss'] = max(scores) if complete and all(
                type(s) in (float, int) and 0 <= s <= 1 for s in scores) else None
    if 'vex_age' in rules or any(spec['vex'] for spec in rules.values()):
        docs, expiries, missing = set(), [], False
        for start in range(0, len(items), 250):
            batch = items[start:start + 250]
            for item, row, result in zip(batch, rows[start:start + 250], evaluate_container_batch(db, batch, now), strict=True):
                complete = not item['identity']['alias_overflow']
                row['vex'] = complete and qualifies(result, now)
                accepted = [s for s in result['statements'] if s.get('accepted') and not s.get('reason')]
                if not complete or not accepted or not result.get('valid_until') or not all(
                        any(s['cve'] == cve for s in accepted) for cve in _item_cves(item)):
                    missing = True
                    continue
                docs.update(s['document_id'] for s in accepted)
                expiries.append(aware(result['valid_until']))
        if 'vex_age' in rules:
            dates = [utc(date) for date in db.scalars(select(VexDocument.issued_at).where(VexDocument.id.in_(docs)))]
            if missing or len(dates) != len(docs):
                dates.append(None)
            checks['vex_age'] = (_age('vex_age', rules['vex_age'], dates, now,
                                      'Oldest applicable trusted VEX document across findings.', expiries)
                                 if rows else _check('vex_age', True, 0, 'No retained vulnerabilities require VEX.'))
    return checks


def _risks(db, scan, rules, now, relief):
    rows = [{**row, 'cve': row['cve'].strip().upper(), 'vex': False} for row in scan.raw_payload['findings']]
    need_signals = rules.keys() & {'kev', 'epss', 'intel_age', 'vex_age'} or any(spec['vex'] for spec in rules.values())
    checks = _intelligence(db, rows, rules, now) if need_signals else {}
    ranks = ('negligible', 'informational', 'low', 'medium', 'high', 'critical')
    scope = 'fixable only' if scan.raw_payload.get('fixable_only') else 'retained findings'
    for key in rules.keys() & _RISK:
        rule = rules[key]
        included = [r for r in rows if not (rule['vex'] and r['vex']) and
                    not _excluded(rule, relief.get(r['cve'], {}))]
        unknown = any(not r['cve'] for r in included)
        if key in ('kev', 'epss'):
            unknown |= any(r[key] is None for r in included)
            count = (len({r['cve'] for r in included if r['kev']}) if key == 'kev' else
                     max((r['epss'] for r in included if r['epss'] is not None), default=0))
        else:
            highest = {}
            for row in included:
                value = row.get('severity', '').lower()
                if value not in ranks:
                    unknown = True
                    continue
                highest[row['cve']] = max(highest.get(row['cve'], 0), ranks.index(value))
            count = sum(score == ranks.index(key) for score in highest.values())
        detail = f"Scan #{scan.id}, {scope}. Maximum {rule['threshold']}. "
        if unknown:
            detail += 'Incomplete severity or intelligence evidence.'
        else:
            detail += f'{len(rows) - len(included)} observations excluded by approved policy.'
        if rule['poam']:
            detail += ' This condition accepts current approved POA&Ms independently of service compliance.'
        checks[key] = _check(key, not unknown and count <= rule['threshold'],
                             'Unknown' if unknown else count, detail)
    return checks


def _signed(db, approval, images, now):
    """Require a same-service Cyber publication receipt, never scan-supplied verification flags."""
    from .cyber_approvals import CyberApproval, digest
    expected = approval.snapshot.get('signing_fingerprint')
    if not expected:
        return False
    remaining = set(images)
    for prior in db.scalars(select(CyberApproval).where(
            CyberApproval.service_id == approval.service_id,
            CyberApproval.status == 'approved', CyberApproval.revoked_at.is_(None),
            CyberApproval.publish_status == 'published').order_by(CyberApproval.id.desc())):
        receipt = prior.publication or {}
        manifest = receipt.get('manifest') or {}
        if (not prior.decided_at or utc(prior.decided_at) > now
                or prior.snapshot_digest != digest(prior.snapshot)
                or prior.snapshot.get('signing_fingerprint') != expected
                or receipt.get('signing_fingerprint') != expected or receipt.get('status') != 'published'
                or receipt.get('verification_status') != 'verified' or receipt.get('signature_status') != 'verified'
                or receipt.get('approval_id') != prior.id or receipt.get('release_key') != prior.release_key
                or manifest.get('approval_id') != prior.id or manifest.get('snapshot_digest') != prior.snapshot_digest
                or manifest.get('artifacts') != receipt.get('artifacts')):
            continue
        for item in receipt['artifacts']:
            if item.get('kind') != 'image':
                continue
            signature = item.get('signature') or {}
            proof = signature.get('signature') or {}
            ref, pin = item['reference'], item['digest']
            if (item.get('source_digest') == pin and item.get('scan_identity_retained') is True
                    and item.get('verification_status') == 'verified' and ref.endswith('@' + pin)
                    and signature.get('signature_status') == 'verified' and proof.get('image') == ref
                    and proof.get('generator') == 'cosign' and proof.get('key_fingerprint') == expected
                    and proof.get('verified_at') and utc(datetime.fromisoformat(proof['verified_at'])) <= now):
                remaining.discard((_repository_identity(item['source_reference']), pin))
                remaining.discard((_repository_identity(ref), pin))
        if not remaining:
            return True
    return False


def _workloads(raw):
    """Compare workload and container identity, host access and effective security context."""
    import json
    resources = (raw.get('service_overview') or {}).get('rendered_resources') or raw.get('rendered_resources')
    if not resources:
        return None, None
    containers, privileges = set(), set()
    for resource in resources:
        metadata = resource.get('metadata', {})
        identity = (resource.get('kind'), metadata.get('namespace', 'default'), metadata.get('name'))
        spec = resource.get('spec') or {}
        if identity[0] == 'CronJob':
            spec = (spec.get('jobTemplate') or {}).get('spec') or {}
        pod = (spec.get('template') or {}).get('spec') or spec
        if identity[0] in ('Role', 'ClusterRole', 'RoleBinding', 'ClusterRoleBinding'):
            privileges.add((identity, json.dumps([resource.get(k) for k in ('rules', 'subjects', 'roleRef')], sort_keys=True)))
        for key in ('hostNetwork', 'hostPID', 'hostIPC', 'shareProcessNamespace',
                    'automountServiceAccountToken', 'serviceAccountName', 'securityContext'):
            if pod.get(key):
                privileges.add((identity, key, json.dumps(pod[key], sort_keys=True)))
        for volume in pod.get('volumes', []):
            if volume.get('hostPath'):
                privileges.add((identity, 'hostPath', json.dumps(volume['hostPath'], sort_keys=True)))
        for kind in ('containers', 'initContainers', 'ephemeralContainers'):
            for container in pod.get(kind, []):
                name = (*identity, kind, container['name'])
                containers.add(name)
                context = container.get('securityContext', {})
                privileges.add((name, json.dumps(context, sort_keys=True)))
    return (containers, privileges) if containers else (None, None)


def _structure(approval, source, images):
    import json
    raw = source.raw_payload
    containers, privileges = _workloads(raw)
    components = {(c.get('ecosystem'), c.get('name'), c.get('version'), c.get('purl'))
                  for c in raw.get('sbom_components', []) if c.get('name') or c.get('purl')}
    dependencies = {json.dumps(item, sort_keys=True) for item in
                    (raw.get('service_overview') or {}).get('dependencies', [])}
    for chart in approval.snapshot['artifacts']:
        dependencies.update(json.dumps(item, sort_keys=True) for item in chart.get('dependencies', []))
    return dict(new_repositories={repo for repo, _ in images}, new_images={pin for _, pin in images},
                new_registries={repo[0] for repo, _ in images}, new_containers=containers,
                new_privileges=privileges, new_dependencies=(dependencies | components) if components else None)


def _changes(db, approval, source, images, baseline, rules, now):
    keys = rules.keys() & SERVICE_KEYS.keys()
    if not keys:
        return {}
    if baseline is None:
        return {key: _check(key, True, 0, 'Service baseline for future releases.') for key in keys}
    if approval.service_id != baseline.service_id:
        raise ValueError('Service baseline mismatch.')
    previous = _structure(baseline, *_source(db, baseline, now))
    current = _structure(approval, source, images)
    results = {}
    for key in keys:
        if current[key] is None or previous[key] is None:
            results[key] = _check(key, False, 'Unknown', 'Comparable retained inventory is missing.')
            continue
        count = len(current[key] - previous[key])
        detail = 'Changes to security contexts or access require review.' if key == 'new_privileges' else (
            f"Compared with approval #{baseline.id}. Maximum {rules[key]['threshold']}.")
        results[key] = _check(key, count <= rules[key]['threshold'], count, detail)
    return results


def _evaluate(db, approval, rules, now, baseline):
    source, images = _source(db, approval, now)
    scan = _assessment(db, source, images, now)
    raw = scan.raw_payload
    checks = {'integrity': _check('integrity', True, f'Scan #{scan.id}',
                                   f'Approved scan #{source.id}. {len(images)} immutable image references.')}
    relief, config_relief = _relief(db, scan, rules, now)
    if rules.keys() & (_RISK | {'intel_age', 'vex_age'}):
        checks.update(_risks(db, scan, rules, now, relief))
    checks.update(_changes(db, approval, source, images, baseline, rules, now))
    if 'scan_age' in rules:
        checks['scan_age'] = _age('scan_age', rules['scan_age'], [utc(scan.scanned_at)], now,
                                  f'Image evidence from scan #{scan.id}.')
    if 'db_age' in rules:
        stamp = scan.scanner_db_built_at
        valid = stamp and utc(stamp) <= utc(scan.scanned_at)
        checks['db_age'] = _age('db_age', rules['db_age'], [utc(stamp) if valid else None], now,
                                f'Scanner database used by scan #{scan.id}.')
    if 'sbom' in rules:
        missing = {pin for _, pin in images} - _inventory(raw)[1]
        checks['sbom'] = _check('sbom', not missing, len(missing), 'Image digests without retained SBOM components.')
    if 'coverage' in rules:
        count = _gaps(raw)
        checks['coverage'] = _check('coverage', not count, count,
            'Missing retained evidence. Vulnerability coverage is limited to the portal scan filters.')
    if 'configuration' in rules:
        from .main import policy_finding_identity
        if source != scan:
            config_relief = _relief(db, source, rules, now)[1]
        original = source.raw_payload
        findings = original.get('policy_findings') or []
        evidence = bool(findings or original.get('configuration_scan') or original.get('config_scan'))
        rule = rules['configuration']
        count = sum(not _excluded(rule, config_relief.get(policy_finding_identity(row), {})) for row in findings)
        checks['configuration'] = _check('configuration', evidence and count <= rule['threshold'],
            count if evidence else 'Unknown', f"Approved configuration scan #{source.id}. Maximum {rule['threshold']}.")
    if 'deployment' in rules:
        run = db.scalar(select(DeploymentValidationRun).where(
            DeploymentValidationRun.service_id == approval.service_id,
            DeploymentValidationRun.execution_id == source.id,
            DeploymentValidationRun.artifact_type == 'ORIGINAL').order_by(DeploymentValidationRun.id.desc()).limit(1))
        verified = (run and run.status == 'VERIFIED' and run.completed_at
                    and utc(source.scanned_at) <= utc(run.completed_at) <= now)
        checks['deployment'] = _check('deployment', verified, run.status if run else 'Missing',
                                       f'Latest original deployment validation for approved scan #{source.id}.')
    if 'compliance' in rules:
        ok = _compliant(db, scan, rules['compliance'], now)
        checks['compliance'] = _check('compliance', ok, 'Compliant' if ok else 'Not established',
                                      'Requires a compliant current service assessment for this scan. '
                                      'POA&M relief requires both this rule and the effective service setting.')
    if 'signature' in rules:
        ok = _signed(db, approval, images, now)
        checks['signature'] = _check('signature', ok, 'Verified' if ok else 'Not established',
                                     'Requires a verified CATS publication receipt for every image under the signing key.')
    return [checks[key] for key in rules]
