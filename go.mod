module github.com/pgpbase/server

go 1.26.0

require (
	github.com/keybase/client/go v0.0.0-20261204234145-59b24b9c83f0
	github.com/keybase/go-codec v0.0.0-20180928230036-164397562123
	github.com/keybase/go-crypto v0.0.0-20261026170941-0bdff31fd453
	github.com/keybase/go-framed-msgpack-rpc v0.0.0-20261029165458-28d582529aa7
	github.com/stellar/go v0.0.0-20221209134558-b4ba6f8e67f2
	golang.org/x/crypto v0.58.0
)

require (
	camlistore.org v0.0.0-20161205184337-c55c8602d3ce // indirect
	github.com/PuerkitoBio/goquery v1.12.0 // indirect
	github.com/andybalholm/cascadia v1.3.3 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/btcsuite/btcd/btcutil v1.2.0 // indirect
	github.com/buger/jsonparser v1.1.1 // indirect
	github.com/coreos/go-systemd v0.0.0-20190620071333-e64a0ec8b42a // indirect
	github.com/coreos/pkg v0.0.0-20180928190104-399ea9e2e55f // indirect
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/go-errors/errors v1.4.2 // indirect
	github.com/golang/groupcache v0.0.0-20241129210726-2c02b8208cf8 // indirect
	github.com/golang/snappy v0.0.4 // indirect
	github.com/hashicorp/golang-lru v0.5.4 // indirect
	github.com/keybase/backoff v1.0.1-0.20160517061000-726b63b835ec // indirect
	github.com/keybase/clockwork v0.1.1-0.20161209210251-976f45f4a979 // indirect
	github.com/keybase/dbus v0.0.0-20220506165403-5aa21ea2c23a // indirect
	github.com/keybase/go-jsonw v0.0.0-20200325173637-df90f282c233 // indirect
	github.com/keybase/go-keychain v0.0.2-0.20260909174218-60d38a4413e3 // indirect
	github.com/keybase/go-logging v0.0.0-20260909170031-52d5b05a21de // indirect
	github.com/keybase/go-merkle-tree v0.0.0-20260909170101-b5943b9f9586 // indirect
	github.com/keybase/go-triplesec v0.0.0-20260909170152-be7629d2f461 // indirect
	github.com/keybase/go-winio v0.4.12-0.20181031203417-0903bf878a72 // indirect
	github.com/keybase/golang-ico v0.0.0-20181117022008-819cbeb217c9 // indirect
	github.com/keybase/msgpackzip v0.0.0-20260909174327-47c0c65d548a // indirect
	github.com/keybase/pipeliner v0.0.0-20260909170448-94c6ed58540b // indirect
	github.com/keybase/saltpack v0.0.0-20260909171118-5bef7952e563 // indirect
	github.com/kyokomi/emoji/v2 v2.2.14 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/miekg/dns v1.1.69 // indirect
	github.com/nf/cr2 v0.0.0-20140528043846-05d46fef4f2f // indirect
	github.com/nfnt/resize v0.0.0-20160724205520-891127d8d1b5 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/pkg/xattr v0.2.2 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/rwcarlsen/goexif v0.0.0-20150520140647-709fab3d192d // indirect
	github.com/stellar/go-xdr v0.0.0-20211103144802-8017fc4bdfee // indirect
	github.com/stretchr/testify v1.11.1 // indirect
	github.com/syndtr/goleveldb v1.0.0 // indirect
	go.uber.org/mock v0.6.0 // indirect
	go4.org v0.0.0-20161118210015-09d86de304dc // indirect
	golang.org/x/image v0.46.0 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/time v0.14.0 // indirect
	golang.org/x/tools v0.51.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
	mvdan.cc/xurls/v2 v2.0.0-00010101000000-000000000000 // indirect
	stathat.com/c/ramcache v1.0.0 // indirect
)

// Match the client module's goleveldb fork — upstream v1.0.0 dropped fields
// (DBStats.MemCompactionActive/TableCompactionActive) that client/go/libkb uses.
replace github.com/syndtr/goleveldb => github.com/keybase/goleveldb v1.0.1-0.20261123171720-74b2471cb276

// The client module's teams package (cmd/api/team_player.go) pulls in
// packages whose dependencies the client module also replaces.
replace mvdan.cc/xurls/v2 => github.com/keybase/xurls/v2 v2.0.1-0.20190725180013-1e015cacd06c

replace camlistore.org v0.0.0-20161205184337-c55c8602d3ce => perkeep.org v0.0.0-20161205184337-c55c8602d3ce
