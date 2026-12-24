// Keep the maintained image transport in the vendored build graph until
// upstream Dockle and deckoder migrate their old containers/image imports.
package deps

import (
	_ "go.podman.io/image/v5/image"
	_ "go.podman.io/image/v5/pkg/blobinfocache"
	_ "go.podman.io/image/v5/pkg/compression"
	_ "go.podman.io/image/v5/pkg/docker/config"
	_ "go.podman.io/image/v5/transports/alltransports"
	_ "go.podman.io/image/v5/types"
)
