module github.com/quantaureum/qau

go 1.26.12

require (
	github.com/awnumar/memguard v0.23.0
	github.com/cloudflare/circl v1.6.5
	github.com/golang/snappy v1.0.0
	github.com/jchv/go-webview2 v0.0.0-20250406165304-0bcfea011047
	github.com/prometheus/client_golang v1.25.0
	github.com/quantaureum/qau/crypto v0.0.0-20261228181017-84495a95821b
	github.com/quantaureum/qau/encoding v0.0.0-00010101000000-000000000000
	github.com/quantaureum/qau/types v0.0.0-20261228181017-84495a95821b
	github.com/rs/zerolog v1.35.1
	github.com/spf13/cobra v1.10.2
	go.etcd.io/bbolt v1.5.1
	golang.org/x/crypto v0.62.0
	golang.org/x/term v0.49.0
	golang.org/x/text v0.45.0
)

require (
	github.com/bits-and-blooms/bitset v1.25.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/google/pprof v0.0.0-20260802141513-ef3492d7dac3 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ronanh/intcomp v1.1.1 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/sync v0.25.0 // indirect
)

require (
	github.com/awnumar/memcall v0.4.0 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/consensys/gnark v0.16.5
	github.com/consensys/gnark-crypto v0.22.1-0.20261109214502-1b28c4e97311
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/prometheus/client_model v0.6.3
	github.com/prometheus/common v0.72.0 // indirect
	github.com/prometheus/procfs v0.22.0 // indirect
	github.com/spf13/pflag v1.0.10 // indirect
	golang.org/x/sys v0.51.0
	google.golang.org/protobuf v1.36.12 // indirect
)

replace (
	github.com/quantaureum/qau/crypto => ./crypto
	github.com/quantaureum/qau/encoding => ./encoding
	github.com/quantaureum/qau/test/integration/testutil => ./tools/tests/integration/testutil
	github.com/quantaureum/qau/types => ./types
)

// Core module dependencies:
// - github.com/cloudflare/circl: Post-quantum cryptography (round-3 CRYSTALS-Dilithium3 sign/dilithium/mode3, round-3 CRYSTALS-Kyber768 kem/kyber/kyber768; not the FIPS 204/203 ML-DSA/ML-KEM formats)
// - golang.org/x/crypto: Standard cryptographic primitives (scrypt, blake2b)
// - github.com/spf13/cobra: CLI framework for qauctl and qaud
// - github.com/consensys/gnark: ZK proof circuits (quantum/, qzkp/, pedersen/)
// - github.com/jchv/go-webview2: Windows desktop wallet GUI (separate module planned)
