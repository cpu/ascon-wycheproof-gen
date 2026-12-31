module github.com/geomys/ascon-wycheproof-gen

go 1.26.4

require github.com/c2sp/wycheproof v0.0.0

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.1 // indirect
	golang.org/x/text v0.39.0 // indirect
)

// TODO: remove after https://github.com/C2SP/wycheproof/pull/268 merges.
replace github.com/c2sp/wycheproof => github.com/cpu/wycheproof v0.0.0-20260811194831-1d0e012f2fb7
