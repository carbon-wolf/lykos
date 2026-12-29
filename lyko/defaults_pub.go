package main

// clientDefaults holds optional built-in connection defaults.
// In the public repository this is intentionally empty; configure via
// ~/.lykos/config.json, LYKO_* environment variables, or CLI flags.
type clientDefaults struct {
	URLs []string
	IPs  []string
	User string
	Pass string
	Tok  string
	STUN string
}

func privateDefaults() clientDefaults {
	return clientDefaults{}
}
