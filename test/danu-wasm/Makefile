src := $(shell find src ../../danu-wasm -name "*.rs") Cargo.toml
wasm := static/wasm_bg.wasm
ts_src := run/main.ts run/tsconfig.json
ts_out := run/main.js
TARGET := --release

build: ${wasm}

${wasm}: ${src}
	wasm-pack build ${TARGET} --target nodejs --out-name wasm --out-dir ./static

run/node_modules: run/package.json
	cd run && npm install

${ts_out}: ${ts_src} ${wasm} run/node_modules
	cd run && npm run build

run: ${ts_out}
	node run/main.js

clean:
	rm -rf static target run/main.js run/node_modules pkg
