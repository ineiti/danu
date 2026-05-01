import * as wasm from "../static/wasm";

function assertEq<T>(actual: T, expected: T, label: string): void {
  if (actual !== expected) {
    throw new Error(
      `${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
    );
  }
}

type TestCase = readonly [name: string, fn: () => void];

const tests: readonly TestCase[] = [
  [
    "demo_construct_and_greet",
    () => {
      const d = new wasm.Demo({ id: 7, name: "world", datas: [] });
      assertEq(d.greet(), "hi 7: world", "greet");
    },
  ],

  [
    "demo_field_getters",
    () => {
      const d = new wasm.Demo({ id: 3, name: "alice", datas: [] });
      assertEq(d.id, 3, "id getter");
      assertEq(d.name, "alice", "name getter");
    },
  ],

  [
    "demo_field_setters",
    () => {
      const d = new wasm.Demo({ id: 1, name: "a", datas: [] });
      d.id = 42;
      d.name = "bob";
      assertEq(d.id, 42, "id after set");
      assertEq(d.name, "bob", "name after set");
      assertEq(d.greet(), "hi 42: bob", "greet after set");
    },
  ],

  [
    "demo_to_json_roundtrip",
    () => {
      const d = new wasm.Demo({ id: 9, name: "x", datas: [] });
      const j = d.toJSON();
      assertEq(j.id, 9, "toJSON.id");
      assertEq(j.name, "x", "toJSON.name");
    },
  ],

  [
    "demo_returns_wrapper",
    () => {
      const a = new wasm.Demo({ id: 5, name: "first", datas: [] });
      const b = a.renamed("second");
      assertEq(b.id, 5, "renamed kept id");
      assertEq(b.name, "second", "renamed updated name");
      assertEq(a.name, "first", "original untouched");
    },
  ],

  [
    "console output",
    () => {
      const a = wasm.Demo.demo();
      for (const key of Object.keys(a.datas)) {
        console.log(key, a.datas[Number(key)].value);
      }
      for (const [key, value] of Object.entries(a.datas)) {
        console.log(key, value.toJSON());
      }
    },
  ],

  // Add more cases here. Pattern:
  //   ['my_test_name', () => { /* assertions */ }],
];

let failed = 0;
for (const [name, fn] of tests) {
  try {
    fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    const msg = e instanceof Error ? e.message : String(e);
    console.error(`FAIL ${name}: ${msg}`);
  }
}

if (failed === 0) {
  console.log(`\n${tests.length} passed`);
  process.exit(0);
} else {
  console.error(`\n${failed} of ${tests.length} failed`);
  process.exit(1);
}
