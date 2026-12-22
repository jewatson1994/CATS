"""Freeze approval evidence without resolving mutable tags or reconstructing scans."""
from __future__ import annotations

import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED, BadZipFile

import yaml
from sqlalchemy import select
from .models import (Execution, RemediationExecution, Finding, PolicyFinding,
                     ExceptionRecord, PolicyExceptionRecord, PoamEntry)
from .deployment_bundle import safe_path, file_digest, dependency_inventory, workload_images
from .execution_summaries import payload_digest
from .overview import image_index_digests, normalize_overview, parse_image_reference
from .runtime_image_manifests import INDEX_BLOCKER
from .service_evidence import current_execution
from .policy_data import review_intelligence_snapshot

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _row(row):
    return {column.key: getattr(row, column.key) for column in row.__table__.columns}


def _registry_name(host):
    host = host.lower()
    return 'docker.io' if host in {'index.docker.io', 'registry-1.docker.io'} else host


def _repository_identity(reference):
    parsed = parse_image_reference(reference)
    registry = _registry_name(parsed['registry'])
    repository = parsed['repository']
    if registry == 'docker.io' and repository == '—':
        repository = 'library'
    return registry, repository, parsed['artifact']


def _registry_path(reference, host, *, explicit_host=False):
    """Return a repository path only if its identity belongs to the configured registry."""
    host = _registry_name(host)
    if explicit_host:
        # Gateway configuration and publication receipts supply a fully
        # qualified registry, including single-label internal hostnames.
        registry, separator, path = reference.split('@', 1)[0].partition('/')
        if not separator or _registry_name(registry) != host:
            return None
        return 'library/' + path if host == 'docker.io' and '/' not in path else path
    registry, namespace, artifact = _repository_identity(reference)
    if registry != host:
        return None
    return artifact if namespace == '—' else namespace + '/' + artifact


def _identity(reference, digest=None):
    reference = str(reference or '').strip().removeprefix('oci://')
    embedded = reference.rsplit('@', 1)[1] if '@' in reference else None
    # Scanner evidence may retain Docker/Syft's full repository digest.
    if isinstance(digest, str) and '@' in digest:
        retained_reference, retained_digest = digest.rsplit('@', 1)
        if (not retained_reference or '@' in retained_reference
                or any(c.isspace() for c in retained_reference)
                or _repository_identity(retained_reference) != _repository_identity(reference)):
            raise ValueError('Retained image digest repository does not match: ' + reference)
        digest = retained_digest
    if digest is not None and not DIGEST.fullmatch(str(digest)):
        raise ValueError('Invalid retained image digest: ' + reference)
    digest = digest or embedded
    if not DIGEST.fullmatch(str(digest or '')) or (embedded and embedded != digest):
        raise ValueError('Missing or inconsistent immutable image digest: ' + reference)
    repository = reference.split('@')[0]
    if ':' in repository.rsplit('/', 1)[-1]:
        repository = repository.rsplit(':', 1)[0]
    if not repository or any(c.isspace() for c in repository):
        raise ValueError('Invalid artifact reference')
    return repository + '@' + digest, digest


def _matches_retained_source(content, retained):
    if isinstance(retained, bytes):
        return content == retained
    # Existing UTF-8 text receipts may omit an original byte-order mark.
    encoded = retained.encode('utf-8')
    return content == encoded or content == b'\xef\xbb\xbf' + encoded


def _charts(files, *, original_archive=None, original_tree=None, verify_tree=False):
    """Validate every retained root and require vendored exact dependencies."""
    result = []
    with tempfile.TemporaryDirectory(prefix='cats-approval-chart-') as temporary:
        root = Path(temporary) / 'text'
        original_root = None
        if original_archive is not None:
            from .helm_archives import extract_chart
            extracted = Path(temporary) / 'package'
            with original_archive.open('rb') as archive:
                extract_chart(archive, 'chart.tgz', extracted)
            markers = {marker.parent for marker in extracted.rglob('Chart.yaml')}
            top = [directory for directory in markers if not markers.intersection(directory.parents)]
            if len(top) != 1:
                raise ValueError('The original Helm archive must contain one chart.')
            original_root = top[0]
        for name, content in files.items():
            target = root / safe_path(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            if not isinstance(content, (str, bytes)):
                raise ValueError('Unsupported retained chart source encoding')
            target.write_bytes(content.encode() if isinstance(content, str) else content)
        chart_paths = {PurePosixPath(name) for name in files if PurePosixPath(name).name == 'Chart.yaml'}
        charts = [str(name) for name in chart_paths
                  if not any(parent / 'Chart.yaml' in chart_paths for parent in name.parent.parents)]
        for name in sorted(charts):
            directory = PurePosixPath(name).parent
            metadata = yaml.safe_load((root / name).read_text(encoding='utf-8'))
            if not isinstance(metadata, dict) or not metadata.get('name') or not metadata.get('version'):
                raise ValueError('Retained chart lacks name or version')
            chart_name = str(metadata['name'])
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', chart_name):
                raise ValueError('Invalid retained chart name')
            sources = {str(PurePosixPath(key).relative_to(directory)): value for key, value in files.items()
                       if PurePosixPath(key).is_relative_to(directory)}
            package_root = original_root or (original_tree / directory if original_tree is not None else None)
            tree_digest = None
            if verify_tree and package_root is not None:
                from .helm_assessment_sources import Sources
                members = {}
                tree_digest = Sources(package_root, lambda: None, original_members=members).digest
                for path, retained in sources.items():
                    content = members.get(path)
                    if not _matches_retained_source(content, retained):
                        raise ValueError('Retained Helm scan source differs from the original chart files.')
                sources = members
            elif original_root is not None:
                for path, retained in sources.items():
                    member = original_root / path
                    if not member.is_file():
                        raise ValueError('Retained Helm scan source differs from the original chart archive.')
                    content = member.read_bytes()
                    if not _matches_retained_source(content, retained):
                        raise ValueError('Retained Helm scan source differs from the original chart archive.')
            dependencies = dependency_inventory(package_root or root / directory, strict=True)
            item = {'kind': 'chart', 'name': chart_name, 'version': str(metadata['version']),
                    'source_root': str(directory), 'sources': sources, 'dependencies': dependencies}
            if verify_tree:
                from .helm_assessment_sources import retained_tree_digest
                item['tree_digest'] = tree_digest or retained_tree_digest(sources)
            result.append(item)
    return result


def _distribution_assessment(db, service, distribution_id, blockers):
    from .discovery_models import DiscoveryDistribution, DiscoveryDistributionScan, service_distributions
    from .scan_coordination import ScanJob
    distribution = db.scalar(service_distributions(service.id).where(DiscoveryDistribution.id == distribution_id))
    if distribution is None:
        blockers.append('This distribution is unavailable for this service.')
        return None, None
    selection = {**distribution.selection, 'id': distribution.id, 'name': distribution.name,
                 'selection_digest': distribution.selection_digest}
    admission = db.scalar(select(DiscoveryDistributionScan).where(
        DiscoveryDistributionScan.distribution_id == distribution.id
    ).order_by(DiscoveryDistributionScan.created_at.desc(), DiscoveryDistributionScan.scan_job_id.desc()).limit(1))
    job = db.get(ScanJob, admission.scan_job_id, populate_existing=True) if admission else None
    execution = db.scalar(select(Execution).where(Execution.service_id == service.id,
        Execution.execution_key == 'public:' + job.id, Execution.scan_scope == 'distribution'
    ).execution_options(populate_existing=True)) if job else None
    if not execution or job.status != 'complete' or job.service_key != service.service_key:
        blockers.append('Complete a successful scan of this saved distribution before requesting Cyber approval.')
        return selection, None
    provenance = (execution.raw_payload.get('service_overview') or {}).get('definition_provenance') or {}
    for context in (provenance, job.payload.get('definition_context') or {}):
        if context.get('distribution_id') != distribution.id or context.get('selection_digest') != distribution.selection_digest:
            blockers.append('The retained scan does not match this distribution selection.')
            return selection, None
    return selection, execution


def readiness(db, service, variant='current_service', remediation_id=None, *, _proposal_execution=None, distribution_id=None,
              _proposal_charts=None):
    db.refresh(service)
    blockers = []
    review_notes = []
    distribution = None
    if distribution_id is not None:
        distribution, execution = _distribution_assessment(db, service, distribution_id, blockers)
    else:
        execution = _proposal_execution or (current_execution(db, service) if service.current_version_id is not None else None)
    result = {'ready': False, 'blockers': blockers, 'execution': execution, 'remediation': None,
              'artifacts': [], 'overview': {}, 'variant': variant, 'review_notes': review_notes,
              'version': (execution.service_version.version if distribution and execution and execution.service_version else
                          service.current_version.version if service.current_version and not distribution else None),
              'scan_date': execution.scanned_at.isoformat() if execution else None}
    if distribution:
        result['distribution'] = distribution
        if variant != 'current_service' or remediation_id is not None:
            blockers.append('A distribution requires its own retained scan. Save and scan a new selection for a changed release.')
            return result
    if variant not in {'current_service', 'cats_remediated'}:
        blockers.append('Unsupported release variant.')
    if execution is None:
        if distribution_id is None:
            blockers.append('A retained scan for the exact current service version is required.')
        return result
    if execution.scan_scope == 'image':
        review_notes.append('Evidence covers the selected image scan only; whole-service configuration and deployment coverage have not been established.')
    payload = json.loads(json.dumps(execution.raw_payload or {}))
    if not execution.complete:
        blockers.append('The selected distribution scan is incomplete.' if distribution else 'The selected current-version scan is incomplete.')
    if execution.payload_digest and execution.payload_digest != payload_digest(payload):
        blockers.append('Retained scan digest mismatch.')
    if not payload.get('sbom_components'):
        blockers.append('Retained SBOM component evidence is required for Export All.')
    raw = dict(payload.get('service_overview') or {})
    from .helm_coverage import assessments, exact_render, record_handoff
    if 'helm_assessments' in raw:
        raw['helm_assessments'] = [dict(row) for row in assessments(raw)]
    record_handoff(raw, payload.get('sbom_images') or [])
    overview = normalize_overview(raw, skipped_images=payload.get('skipped_images') or [],
        skipped_charts=payload.get('skipped_charts') or [], incomplete=not execution.complete, digest_resolver=None)
    for item in overview['missing_evidence']:
        blockers.append(f"Missing {item.get('type', 'scan')} evidence: {item.get('item')} - {item.get('reason')}")
    if overview['warnings']:
        review_notes.append('Retained render warnings require Cyber review.')
    files = dict(payload.get('helm_source_files') or payload.get('source_files') or {})
    values = list(payload.get('helm_values_files') or [])
    resources = raw.get('rendered_resources') or payload.get('rendered_resources') or []
    rendered = yaml.safe_dump_all(resources, sort_keys=False) if resources else ''
    image_rows = list(raw.get('images') or raw.get('container_images') or [])
    if distribution:
        sbom_identities = dict.fromkeys((row['image'], row.get('image_digest'))
                                        for row in payload.get('sbom_components', []) if row.get('image'))
        image_rows.extend({'image': ref, 'digest': digest} for ref, digest in sbom_identities)
        image_rows.extend(payload.get('sbom_images') or [])
    image_rows.extend({'image': row['image'], 'digest': row.get('image_digest')}
        for row in payload.get('findings', []) if row.get('image'))
    candidate_path = None
    record = None
    if variant == 'cats_remediated':
        record = db.get(RemediationExecution, remediation_id) if remediation_id else None
        result['remediation'] = record
        if not record or record.service_id != service.id or record.source_execution_id != execution.id or record.source_version_id != service.current_version_id:
            blockers.append('Candidate must belong to the exact current service scan and version.')
        else:
            if record.remediation_status != 'complete' or record.verification_status != 'verified':
                review_notes.append(f'Candidate remediation: {record.remediation_status}; deployment verification: {record.verification_status}.')
            scans = record.scan_results or {}
            if any((scans.get(key) or {}).get('status') != 'PASS' for key in ('configuration', 'vulnerabilities')):
                review_notes.append('Candidate scan checks did not all pass. Review retained findings and scan coverage.')
            if (record.workflow_inputs or {}).get('excluded_charts') or (record.workflow_inputs or {}).get('validation_skipped'):
                review_notes.append('Candidate has excluded charts or skipped validation; review the retained remediation scope.')
            try:
                from . import main
                from .remediation_delivery import retained_candidate, checked_inventory
                candidate_path = retained_candidate(record, main.REMEDIATION_JOB_ROOT)
                with ZipFile(candidate_path) as archive:
                    names = checked_inventory(archive)
                    manifest = json.loads(archive.read('manifest.json'))
                    if manifest.get('source_execution_id') != execution.id or manifest.get('source_version_id') != service.current_version_id:
                        raise ValueError('Candidate source identity mismatch')
                    deployment = manifest.get('deployment_manifest') or {}
                    if not deployment.get('deployment'):
                        review_notes.append('Candidate deployment inventory is unavailable; deployability has not been established.')
                    for name, item in (deployment.get('files') or {}).items():
                        if name not in names:
                            raise ValueError('Candidate deployment file is missing')
                        with archive.open(name) as stream:
                            digest = 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest()
                        if digest != item.get('sha256') or archive.getinfo(name).file_size != item.get('bytes'):
                            raise ValueError('Candidate deployment file digest mismatch')
                    if deployment and not deployment.get('files'):
                        raise ValueError('Candidate deployment file inventory is missing')
                    files = {name[10:]: archive.read(name) for name in names if name.startswith('candidate/') and not name.endswith('/')}
                    values = list(manifest.get('values_files') or [])
                    rendered = archive.read('scans/rendered-after.yaml').decode('utf-8') if 'scans/rendered-after.yaml' in names else ''
                    config_scan = json.loads(archive.read('scans/trivy-config-after.json')) if 'scans/trivy-config-after.json' in names else None
                    if config_scan is not None and not isinstance(config_scan, dict):
                        raise ValueError('Candidate configuration scan evidence is invalid')
                    replacements = {}
                    for item in manifest.get('images') or []:
                        if not item.get('remediated'):
                            raise ValueError('Candidate contains an unresolved image')
                        replacement = {'image': item['remediated'], 'digest': item.get('remediated_digest')}
                        if item.get('archive_path'):
                            name = safe_path(item['archive_path'])
                            if name not in names:
                                raise ValueError('Candidate image archive is missing')
                            with archive.open(name) as stream:
                                actual = 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest()
                            if actual != 'sha256:' + str(item.get('artifact_sha256') or '').removeprefix('sha256:'):
                                raise ValueError('Candidate image archive digest mismatch')
                            replacement.update(archive_path=name, archive_digest=actual)
                        replacements[item.get('original')] = replacement
                        if not item.get('evidence') or any(value != 'complete' for value in item['evidence'].values()):
                            raise ValueError('Candidate patched image scan evidence is incomplete')
                    patched = list((record.scan_results or {}).get('images') or {})
                    if len(patched) != len(manifest.get('images') or []):
                        raise ValueError('Candidate patched image scan inventory mismatch')
                    vulnerability_scans = {}
                    for patch in patched:
                        for name in (f'scans/{patch}-grype-after.json', f'sbom/{patch}.json'):
                            if name not in names or not isinstance(json.loads(archive.read(name)), dict):
                                raise ValueError('Candidate image scanner/SBOM artifact is unavailable')
                        name = f'scans/{patch}-grype-full-after.json'
                        if name not in names:
                            name = f'scans/{patch}-grype-after.json'
                        vulnerability_scans[patch] = json.loads(archive.read(name))
                    image_rows = [replacements.get(item.get('image') or item.get('reference'), item) if isinstance(item, dict) else replacements.get(item, item) for item in image_rows]
                    image_rows.extend(replacements.values())
                    result['candidate_manifest'] = manifest
                    result['candidate_config_scan'] = config_scan
                    result['candidate_vulnerability_scans'] = vulnerability_scans
            except (ValueError, OSError, KeyError, TypeError, BadZipFile) as exc:
                blockers.append(str(exc))
    helm_required = bool(values or any(PurePosixPath(name).name == 'Chart.yaml' for name in files) or (not candidate_path and (raw.get('charts') or raw.get('helm_charts')))
                         or payload.get('helm_charts') or payload.get('chart_inputs'))
    if helm_required and not files:
        blockers.append('Complete retained Helm chart sources are required for approved publication.')
    private_renders = set()
    for row in assessments(raw):
        identity = row.get('chart_identity')
        if exact_render(row) and (row.get('private_operator_values') or row.get('sensitive_render')) and isinstance(identity, dict):
            private_renders.add((identity.get('name'), identity.get('version'), identity.get('digest')))
    if helm_required and not rendered.strip() and not private_renders:
        blockers.append('Verified Helm rendering evidence is required for chart publication.')
    for name in values:
        if name not in files:
            blockers.append('Missing retained scan values file: ' + str(name))
    charts = []
    verify_tree = bool(helm_required and assessments(raw) and not candidate_path)
    try:
        if _proposal_execution is not None and _proposal_charts is not None:
            charts = _proposal_charts
        else:
            original_archive = original_tree = None
            if verify_tree and execution.execution_key.startswith('public:'):
                from . import main
                from .scan_coordination import ScanJob
                from .runtime_candidate_assessment import _archive
                job = db.get(ScanJob, execution.execution_key.removeprefix('public:'))
                if job and (job.service_key == service.service_key or job.payload.get('pipeline_execution_id') == execution.id):
                    if job.payload.get('chart_archive_digest'):
                        original_archive = _archive(job, job.payload['chart_archive_digest'])
                    else:
                        directory = 'worker-charts' if job.payload.get('worker_sources') else 'charts'
                        tree = main.PUBLIC_JOB_ROOT / job.id / 'input' / directory
                        if tree.is_dir():
                            original_tree = tree
            charts = _charts(files, original_archive=original_archive, original_tree=original_tree, verify_tree=verify_tree)
    except (ValueError, OSError, yaml.YAMLError, tarfile.TarError) as exc:
        blockers.append(str(exc))
    if verify_tree:
        source_identities = {(c['name'], c['version'], c.get('tree_digest')) for c in charts}
        rendered_identities = set()
        for row in assessments(raw):
            identity = row.get('chart_identity')
            if exact_render(row) and isinstance(identity, dict):
                rendered_identities.add((identity.get('name'), identity.get('version'), identity.get('digest')))
        if not source_identities or not source_identities.issubset(rendered_identities):
            blockers.append('Each chart package must match an exact Helm assessment by name, version and original content digest.')
        if not rendered.strip() and not source_identities.issubset(private_renders):
            blockers.append('Each retained chart requires verified Helm rendering evidence.')
        elif private_renders:
            review_notes.append('Sensitive rendered manifests were withheld. The release contains the assessed chart sources.')
    # Charts discovered by the scanner must be represented, never quietly omitted.
    known = {(item['name'], item['version']) for item in charts}
    known.update((item['name'], item['version']) for chart in charts
                 for item in chart['dependencies'] if item.get('vendored'))
    for item in ([] if candidate_path else raw.get('charts') or raw.get('helm_charts') or []):
        if not isinstance(item, dict) or (str(item.get('name') or item.get('chart') or ''), str(item.get('version') or '')) not in known:
            blockers.append('A scanned chart cannot be matched to retained exact chart sources.')
    indexes = image_index_digests(raw)
    identities = {}
    for item in image_rows:
        reference = item.get('image') or item.get('reference') or item.get('name') if isinstance(item, dict) else item
        digest = item.get('digest') or item.get('image_digest') if isinstance(item, dict) else None
        try:
            if isinstance(item, dict) and item.get('archive_path'):
                identities[reference] = {'kind': 'image', 'reference': reference,
                    'digest': item['archive_digest'], 'archive_path': item['archive_path']}
                continue
            # Old scans sometimes stored the tag itself in image_digest. It is
            # not an immutable identity; retain that limitation for Cyber review.
            if not digest or digest == reference:
                if '@' not in str(reference):
                    from .cyber_release_publication import image_source
                    image_source(reference)  # Validate syntax without registry access.
                    identities.setdefault(reference, {'kind': 'image', 'reference': reference,
                        'digest': None, 'resolve_at_publication': True})
                    continue
            pinned, digest = _identity(reference, digest)
            if digest in indexes:
                blockers.append(INDEX_BLOCKER)
                continue
            if reference in identities and identities[reference]['digest'] and identities[reference]['digest'] != digest:
                raise ValueError('Conflicting retained image digests: ' + reference)
            identities[reference] = {'kind': 'image', 'reference': pinned, 'digest': digest}
        except ValueError as exc:
            blockers.append(str(exc))
    try:
        for reference in workload_images(rendered):
            if reference not in identities:
                if '@' in reference:
                    pinned, digest = _identity(reference)
                    if digest in indexes:
                        blockers.append(INDEX_BLOCKER)
                        continue
                    identities[reference] = {'kind': 'image', 'reference': pinned, 'digest': digest}
                else:
                    from .cyber_release_publication import image_source
                    image_source(reference)
                    identities[reference] = {'kind': 'image', 'reference': reference, 'digest': None, 'resolve_at_publication': True}
    except (ValueError, yaml.YAMLError) as exc:
        blockers.append('Rendered image reference is invalid: ' + str(exc))
    if record and candidate_path:
        overview = normalize_overview({'source': 'CATS Remediated candidate', 'images': image_rows,
            'charts': [{'name': item['name'], 'version': item['version']} for item in charts]}, digest_resolver=None)
    for reference, item in identities.items():
        if item.get('resolve_at_publication'):
            review_notes.append('Image identity was not retained for ' + reference + '. Its tag will be resolved at publication and may differ from the scanned image.')
    if distribution:
        def image_key(reference):
            parsed = parse_image_reference(reference)
            return (*_repository_identity(reference), parsed['digest'] if parsed['digest'] != '—' else parsed['version'])
        expected = {image_key(reference) for reference in distribution['images']}
        observed = [(image_key(ref), image_key(item['reference'])) for ref, item in identities.items()]
        matched = {key for pair in observed for key in pair if key in expected}
        approved_pins = {pin for source, pin in observed if source in expected or pin in expected}
        allowed_sources = expected | approved_pins
        if matched != expected or any(source not in allowed_sources and pin not in expected for source, pin in observed):
            blockers.append('The scanned image inventory differs from the saved distribution. Review and rescan this selection.')
        documents = [*payload.get('evidence_documents', []), *payload.get('evidence_unavailable', [])]
        if any(doc.get('image') and image_key(doc['image']) not in allowed_sources for doc in documents):
            blockers.append('Retained scanner or SBOM evidence identifies an image outside the saved distribution.')
        if any(not item.get('digest') for item in identities.values()):
            blockers.append('An immutable image digest is required for each image in this distribution.')
        if charts or files:
            blockers.append('This distribution scan contains chart sources outside its selected image inventory.')
    if not identities and not charts:
        blockers.append('No complete retained image or chart inventory is available.')
    if distribution:
        review_notes.append('The distribution records the selected chart identities. Publication delivers the selected container images by digest.')
    elif not charts:
        review_notes.append('No Helm charts were supplied for this release.')
    configuration_available = (result.get('candidate_config_scan') is not None if record else
        bool(payload.get('policy_findings') or payload.get('configuration_scan') or payload.get('config_scan')))
    if not configuration_available:
        review_notes.append('No configuration findings or scan-completion record was retained. Configuration coverage is not established.')
    result['review_notes'] = list(dict.fromkeys(review_notes))
    inventory = {}
    for source, item in identities.items():
        artifact = inventory.setdefault(item['reference'], {**item, 'source_references': []})
        artifact['source_references'].append(source)
    # Findings repeat an image's identity once per CVE; report each problem once.
    blockers[:] = dict.fromkeys(blockers)
    result.update(ready=not blockers, overview=overview, payload=payload, source_files=files,
        rendered=rendered, values_files=values, candidate_path=candidate_path,
        artifacts=list(inventory.values()) + charts)
    return result


def _package_chart(artifact, path):
    with tarfile.open(path, 'w:gz', format=tarfile.PAX_FORMAT) as archive:
        for name, content in sorted(artifact['sources'].items()):
            content = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(artifact['name'] + '/' + safe_path(name))
            info.size, info.mode, info.mtime = len(content), 0o644, 0
            archive.addfile(info, io.BytesIO(content))


def _finding_identifiers(findings):
    """Identifiers from the retained pipeline, Grype and Trivy evidence formats."""
    rows = list(findings.get('vulnerabilities') or [])
    for scan in (findings.get('vulnerability_scans') or {}).values():
        if not isinstance(scan, dict):
            continue
        rows.extend(scan.get('matches') or [])
        for target in scan.get('Results') or []:
            if isinstance(target, dict):
                rows.extend(target.get('Vulnerabilities') or [])
    for row in rows:
        if isinstance(row, dict):
            yield row.get('cve') or row.get('finding') or row.get('VulnerabilityID') or (row.get('vulnerability') or {}).get('id') or ''


def _service_context(service, readiness):
    """Small, frozen review context; never borrow baseline topology for a candidate."""
    from collections import Counter
    from .architecture import build_architecture_graph, _resource_list
    from .compose_architecture import compose_services

    if readiness['remediation']:
        payload = {'service_overview': readiness['overview'],
                   'rendered_resources': [row for row in yaml.safe_load_all(readiness['rendered'])
                                          if isinstance(row, dict)]}
    else:
        payload = readiness['payload']
    resources = _resource_list(payload)
    compose = compose_services(payload)
    kinds = {item['kind'] for item in readiness['artifacts']}
    deployment_types = []
    if compose:
        deployment_types.append('Docker Compose')
    if 'chart' in kinds:
        deployment_types.append('Helm')
    elif resources:
        deployment_types.append('Kubernetes manifests')
    if not deployment_types and 'image' in kinds:
        deployment_types.append('Container images')
    architecture = None
    if resources or compose:
        graph = build_architecture_graph(payload, layouts=False)
        architecture = {
            'components': dict(sorted(Counter(node['kind'] for node in graph['nodes']).items())),
            'relationships': len(graph['relationships']),
            'unresolved': len(graph['unresolved']),
            'incomplete': graph['incomplete'],
            'basis': 'Declared configuration; runtime reachability is not verified',
        }
    return {'description': str(service.description or '').strip()[:600],
            'owner': str(service.owner or '').strip()[:240],
            'deployment_types': deployment_types, 'architecture': architecture}


def freeze(db, service, auth, readiness, folder: Path):
    if not readiness['ready'] or readiness['blockers']:
        raise ValueError('Approval evidence is not ready')
    # Recheck mutable source state at the moment the snapshot is made.
    def refresh_evidence():
        if readiness.get('runtime_candidate_id') is not None:
            from .runtime_candidates import RuntimeReleaseCandidate, assessment_for_review
            candidate = db.get(RuntimeReleaseCandidate, readiness['runtime_candidate_id'])
            return assessment_for_review(db, candidate, service)
        if readiness.get('proposal_id') is not None:
            from .proposal_assessments import assess
            return assess(db, service, readiness['proposal_id'])
        return globals()['readiness'](db, service, readiness['variant'],
            readiness['remediation'].id if readiness['remediation'] else None,
            distribution_id=(readiness.get('distribution') or {}).get('id'))
    fresh = refresh_evidence()
    if (not fresh['ready'] or fresh['execution'].id != readiness['execution'].id
            or fresh.get('runtime_evidence') != readiness.get('runtime_evidence')):
        raise ValueError('Approval evidence changed; refresh readiness')
    readiness = fresh
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    execution, record = readiness['execution'], readiness['remediation']
    exceptions = [_row(row) for row in db.scalars(select(ExceptionRecord).join(Finding).where(Finding.service_id == service.id))]
    exceptions += [_row(row) for row in db.scalars(select(PolicyExceptionRecord).join(PolicyFinding).where(PolicyFinding.service_id == service.id))]
    snapshot = {'schema_version': 'cats.cyber-approval/v1', 'variant': readiness['variant'],
        'service_id': service.id, 'service_key': service.service_key, 'version': readiness['version'],
        'source_execution_id': execution.id, 'source_version_id': execution.service_version_id,
        'scan_date': execution.scanned_at.isoformat(), 'overview': readiness['overview'],
        'evidence_scope': 'remediation-candidate' if record else f'current-{execution.scan_scope}-scan',
        'review_notes': readiness['review_notes'],
        'service_context': _service_context(service, readiness),
        'findings': {'summary': record.after_snapshot, 'configuration': readiness['candidate_config_scan'],
                     'vulnerability_scans': readiness['candidate_vulnerability_scans']} if record else {'vulnerabilities': readiness['payload'].get('findings', []), 'configuration': readiness['payload'].get('policy_findings', [])},
        'mitigations': [_row(row) for row in db.scalars(select(PoamEntry).where(PoamEntry.service_id == service.id))],
        'exceptions': exceptions, 'remediation': _row(record) if record else None, 'artifacts': []}
    if readiness.get('distribution'):
        snapshot.update(distribution=readiness['distribution'], evidence_scope='service-distribution-scan')
    if readiness.get('runtime_candidate_id') is not None:
        snapshot.update(runtime_evidence=readiness['runtime_evidence'], evidence_scope='runtime-release-candidate')
    if readiness.get('proposal_id') is not None:
        snapshot.update(amendment_proposal_id=readiness['proposal_id'],
            proposal_assessment_id=readiness['proposal_assessment_id'],
            proposal_assessment_digest=readiness['proposal_assessment_digest'],
            evidence_scope='proposed-service-scan')
    snapshot['risk_intelligence'] = review_intelligence_snapshot(
        _finding_identifiers(snapshot['findings']), datetime.now(timezone.utc).isoformat())
    snapshot = json.loads(_json(snapshot))
    snapshot['source_payload_digest'] = payload_digest(readiness['payload'])
    for index, item in enumerate(readiness['artifacts']):
        artifact = {key: value for key, value in item.items() if key not in ('sources', 'runtime_archive_path', 'runtime_archive_digest')}
        if item['kind'] == 'chart':
            path = folder / f'chart-{index}.tgz'
            if readiness.get('runtime_candidate_id') is not None:
                source = Path(item['runtime_archive_path'])
                if source.is_symlink() or not source.is_file():
                    raise ValueError('Retained runtime chart archive unavailable')
                shutil.copyfile(source, path)
                if file_digest(path) != item['runtime_archive_digest']:
                    raise ValueError('Retained runtime chart archive digest changed')
            else:
                _package_chart(item, path)
            artifact.update(path=str(path.resolve()), digest=file_digest(path))
        if item.get('archive_path'):
            path = folder / f'image-{index}.tar'
            with ZipFile(readiness['candidate_path']) as archive, archive.open(item['archive_path']) as source, path.open('wb') as output:
                shutil.copyfileobj(source, output)
            if file_digest(path) != item['digest']:
                raise ValueError('Candidate image archive changed while freezing')
            artifact.update(path=str(path.resolve()), format='docker-archive')
        snapshot['artifacts'].append(artifact)
    from .service_exports import write_all
    evidence = folder / 'all.zip'
    baseline = folder / 'current-service-all.zip' if record else evidence
    if readiness.get('runtime_candidate_id') is not None:
        with ZipFile(evidence, 'w', ZIP_DEFLATED) as archive:
            archive.writestr('runtime-candidate.json', _json(readiness['runtime_evidence']))
            archive.writestr('sbom-components.json', _json(readiness['payload'].get('sbom_components', [])))
            from .service_exports import _execution_evidence_zip
            retained_ids = set()
            for source in readiness['runtime_evidence'].get('assessments', []):
                source_id = source.get('execution_id')
                if source_id is None or source_id in retained_ids:
                    continue
                retained_ids.add(source_id)
                assessment = db.get(Execution, source_id)
                if not assessment or assessment.service_id != service.id or not assessment.complete:
                    raise ValueError('A component assessment is no longer available in this service')
                payload = assessment.raw_payload or {}
                archive.writestr(f'assessments/{source_id}/source-scan.json', _json(payload))
                for category in ('scanner', 'sbom'):
                    if any(doc.get('category') == category for doc in payload.get('evidence_documents', [])):
                        archive.writestr(f'assessments/{source_id}/{category}.zip',
                                         _execution_evidence_zip(service.service_key, assessment, category))
        exported = {'entries': []}
    elif readiness.get('distribution'):
        from .service_exports import _execution_evidence_zip
        with ZipFile(evidence, 'w', ZIP_DEFLATED) as archive:
            archive.writestr('distribution.json', _json(readiness['distribution']))
            archive.writestr('sbom-components.json', _json(readiness['payload']['sbom_components']))
            for category, name in [('scanner', 'raw-scanner-outputs.zip'), ('sbom', 'sboms.zip')]:
                if any(d.get('category') == category for d in readiness['payload'].get('evidence_documents', [])):
                    archive.writestr(name, _execution_evidence_zip(service.service_key, execution, category))
        exported = {'entries': []}
    elif readiness.get('proposal_id') is not None:
        with ZipFile(evidence, 'w', ZIP_DEFLATED) as archive:
            archive.writestr('proposed-scan.json', _json(readiness['payload']))
            archive.writestr('proposed-sbom.json', _json(readiness['payload'].get('sbom_components', [])))
        exported = {'entries': []}
    else:
        with baseline.open('wb') as output:
            exported = write_all(output, service, db, auth)
    unavailable = [item['name'] for item in exported.get('entries', []) if item.get('status') != 'included']
    if unavailable:
        raise ValueError('Export All evidence unavailable: ' + ', '.join(unavailable))
    context_evidence = None
    if readiness.get('distribution') or readiness.get('proposal_id') is not None or readiness.get('runtime_candidate_id') is not None:
        # The selected scan is the approval evidence. A newly discovered service
        # may have no current-service baseline; retain the contextual export's
        # explicit unavailable entries instead of requiring an unrelated scan.
        # Integrity failures still propagate from write_all.
        context_evidence = folder / 'service-context-all.zip'
        with context_evidence.open('wb') as output:
            context_export = write_all(output, service, db, auth)
        snapshot['service_context_evidence'] = {
            'archive_name': 'service-context/all.zip',
            'digest': file_digest(context_evidence),
            'evidence_scope': 'current-service-context-not-selected-scan',
            'entries': context_export.get('entries', []),
        }
    if record:
        shutil.copyfile(readiness['candidate_path'], folder / 'candidate.zip')
        snapshot['candidate'] = {'path': str((folder / 'candidate.zip').resolve()), 'digest': file_digest(folder / 'candidate.zip')}
        snapshot['current_service_evidence'] = {'path': str(baseline.resolve()), 'digest': file_digest(baseline), 'evidence_scope': 'current-service-baseline-not-candidate'}
    with ZipFile(evidence, 'w' if record else 'a', ZIP_DEFLATED) as archive:
        if context_evidence:
            archive.write(context_evidence, 'service-context/all.zip')
        if record:
            archive.write(baseline, 'current-service-baseline/all.zip')
            archive.write(folder / 'candidate.zip', 'candidate/candidate.zip')
            archive.writestr('candidate/configuration-scan.json', _json(readiness['candidate_config_scan']))
        if record:
            from openpyxl import Workbook
            workbook = Workbook()
            workbook.remove(workbook.active)
            for name, content in [('Candidate findings', snapshot['findings']), ('Candidate scans', record.scan_results), ('Mitigations', snapshot['mitigations']), ('Exceptions', snapshot['exceptions'])]:
                sheet = workbook.create_sheet(name)
                sheet.append(['Evidence scope', 'Record'])
                entries = content if isinstance(content, list) else [content]
                for entry in entries:
                    sheet.append(['CATS Remediated candidate' if name.startswith('Candidate') else 'Service context at approval', _json(entry)])
            stream = io.BytesIO()
            workbook.save(stream)
            workbook.close()
            archive.writestr('candidate/evidence.xlsx', stream.getvalue())
        from .portable_release_capture import encode_capture
        encoded, history_posture = encode_capture(db, service, snapshot)
        if history_posture is not None:
            snapshot['history_posture'] = history_posture
        archive.writestr('frozen-snapshot.json', _json(snapshot))
        archive.writestr('replica-service.json', encoded)
        archive.writestr('source-scan.json', _json(readiness['payload']))
        archive.writestr('scan-values-files.json', _json(readiness['values_files']))
        archive.writestr('rendered.yaml', readiness['rendered'])
        for name, content in readiness['source_files'].items():
            archive.writestr('chart-sources/' + safe_path(name), content)
        for item in snapshot['artifacts']:
            if item['kind'] == 'chart':
                archive.write(item['path'], 'charts/' + Path(item['path']).name)
    final = refresh_evidence()
    if (not final['ready'] or final['execution'].id != execution.id
            or payload_digest(final['payload']) != payload_digest(readiness['payload'])
            or final.get('runtime_evidence') != readiness.get('runtime_evidence')
            or (record and file_digest(readiness['candidate_path']) != record.artifact_digest)):
        raise ValueError('Service evidence changed while freezing; retry the request')
    snapshot['evidence'] = {'path': str(evidence.resolve()), 'digest': file_digest(evidence),
                            'format': ('cats-runtime-evidence-v1' if readiness.get('runtime_candidate_id') is not None
                                else 'cats-distribution-evidence-v1' if readiness.get('distribution') else 'cats-export-all-v1'),
                            'evidence_scope': snapshot['evidence_scope']}
    return snapshot
