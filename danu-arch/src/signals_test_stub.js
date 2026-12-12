// Stand-in for `@preact/signals-core` in danu-arch's browser tests: the
// wasm-bindgen test runner loads plain ES modules and cannot resolve the
// package name. The tests only read and write `signal.value`.
export function signal(value) {
  return { value };
}
