package rollout

const (
	BlueGreen = "blue_green"
	Canary    = "canary"
)

func Valid(strategy string) bool {
	return strategy == "" || strategy == BlueGreen || strategy == Canary
}
