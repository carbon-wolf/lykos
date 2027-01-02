package common

// These are grant presets, never handshake roles or legacy keysfile entries.
const (
	RoleObserver = "observer"
	RoleReader   = "reader"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

const (
	RegistryWork      = "registry-work-v1"
	RegistryDone      = "registry_done"
	RegistryConfirmed = "registry-v1-persisted-denied-cleanup-confirmed"
	OwnJobs           = "own_jobs"
)

// RegistryRevoked confirms only the hub-side fence and persistence.
const RegistryRevoked = "registry-v1-persisted-denied-cleanup-unknown"
