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
      const d = new wasm.Demo({ id: 7, name: "world", datas: new Map() });
      assertEq(d.greet(), "hi 7: world", "greet");
    },
  ],

  [
    "demo_field_getters",
    () => {
      const d = new wasm.Demo({ id: 3, name: "alice", datas: new Map() });
      assertEq(d.id, 3, "id getter");
      assertEq(d.name, "alice", "name getter");
    },
  ],

  [
    "demo_field_setters",
    () => {
      const d = new wasm.Demo({ id: 1, name: "a", datas: new Map() });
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
      const d = new wasm.Demo({ id: 9, name: "x", datas: new Map() });
      const j = d.toJSON();
      assertEq(j.id, 9, "toJSON.id");
      assertEq(j.name, "x", "toJSON.name");
    },
  ],

  [
    "demo_returns_wrapper",
    () => {
      const a = new wasm.Demo({ id: 5, name: "first", datas: new Map() });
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
      for (const [key, value] of a.datas) {
        console.log(key, value.toJSON());
      }
      const b = wasm.DatahogState.demo_nodes();
      const id0 = b.ids[0];
      assertEq(b.nodes.has(id0.value), true, "nodes lookup by NodeIDValue");
      for (const [key, value] of b.nodes) {
        console.log("------");
        console.log(key);
        console.log(value.data.get(3)?.enum);
        console.log(JSON.stringify(value.data.get(3)?.toJSON(), undefined, 2));
      }
    },
  ],

  [
    "map_with_primitive_key_roundtrips",
    () => {
      const d = new wasm.Demo({ id: 1, name: "n", datas: new Map() });
      // Values must be serde-shaped, not wrapper-class instances; toJSON()
      // produces the plain { variant, value? } form the setter expects.
      const fresh = new Map<number, wasm.SimpleData>();
      fresh.set(
        0,
        wasm.SimpleData.Empty().toJSON() as unknown as wasm.SimpleData,
      );
      fresh.set(
        1,
        wasm.SimpleData.Text("hello").toJSON() as unknown as wasm.SimpleData,
      );
      d.set_datas(fresh);
      const out = d.datas;
      assertEq(out instanceof Map, true, "datas getter returns a real JS Map");
      assertEq(out.size, 2, "size after set_datas");
      assertEq(
        out.has(1),
        true,
        "Map.has(1) hits — primitive key passes through natively",
      );
      const got = out.get(1)!;
      const json = got.toJSON() as unknown as { Text: string };
      assertEq(json.Text, "hello", "value lookup round-trip");
    },
  ],

  [
    "map_with_complex_key_roundtrips",
    () => {
      const s = wasm.DatahogState.demo_nodes();
      const id = s.ids[0];
      assertEq(typeof id.value, "string", "NodeIDValue is a string");
      const node = s.nodes.get(id.value);
      if (!node) throw new Error("expected node lookup by NodeIDValue to hit");
      assertEq(node.title, "Root", "root title");
    },
  ],

  [
    "toJSON_flattens_numeric_keyed_maps_to_objects",
    () => {
      const s = wasm.DatahogState.demo_nodes();
      // User1's first ShardData entry is a SchemaInstance, whose `values` field
      // is HashMap<u32, SchemaValue> — the case that previously made toJSON()
      // return undefined under json_compatible().
      const userNode = s.nodes.get(s.ids[1].value)!;
      const entry = userNode.data.get(0)!;
      const json = entry.toJSON() as unknown as {
        SchemaInstance: {
          values: Record<string, unknown>;
          foreign: unknown[];
        };
      };
      // No more silent undefined.
      assertEq(typeof json, "object", "toJSON returns an object");
      // Numeric HashMap keys are stringified into a plain object.
      const valueMap = json.SchemaInstance.values;
      assertEq(typeof valueMap, "object", "values is an object");
      assertEq(
        Object.keys(valueMap).sort().join(","),
        "0,1",
        "numeric keys stringified in toJSON",
      );
      // And the whole thing is JSON.stringify-clean (no `undefined`, no [object Map]).
      const str = JSON.stringify(entry.toJSON());
      assertEq(
        str.includes("test@example.com"),
        true,
        "stringify keeps content",
      );
      assertEq(str.includes("[object Map]"), false, "no Map leakage");
    },
  ],

  // Add more cases here. Pattern:
  //   ['my_test_name', () => { /* assertions */ }],
];

async function asyncAssert<T>(
  actual: Promise<T>,
  expected: T,
  label: string,
): Promise<void> {
  const v = await actual;
  if (v !== expected) {
    throw new Error(
      `${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(v)}`,
    );
  }
}

const asyncTests: ReadonlyArray<readonly [string, () => Promise<void>]> = [
  [
    "result_self_ok_returns_wrapper",
    async () => {
      const rd = await wasm.ResultDemo.try_make("ok");
      assertEq(rd instanceof wasm.ResultDemo, true, "instance of wrapper");
      assertEq(rd.label, "ok", "label getter");
    },
  ],
  [
    "result_self_err_throws",
    async () => {
      let threw = false;
      try {
        await wasm.ResultDemo.try_make("");
      } catch (e) {
        threw = true;
        const msg = e instanceof Error ? e.message : String(e);
        assertEq(
          msg.includes("label must not be empty"),
          true,
          "error message propagated",
        );
      }
      assertEq(threw, true, "promise rejected");
    },
  ],
  [
    "result_native_ok",
    async () => {
      const rd = new wasm.ResultDemo({ label: "hello" });
      await asyncAssert(rd.try_label(), "hello", "string ok");
    },
  ],
  [
    "result_native_err_throws",
    async () => {
      const rd = new wasm.ResultDemo({ label: "" });
      let threw = false;
      try {
        await rd.try_label();
      } catch (e) {
        threw = true;
      }
      assertEq(threw, true, "promise rejected");
    },
  ],
  [
    "result_other_wrapper_ok",
    async () => {
      const rd = new wasm.ResultDemo({ label: "world" });
      const demo = await rd.try_to_demo();
      assertEq(demo instanceof wasm.Demo, true, "Demo wrapper returned");
      assertEq(demo.name, "world", "Demo.name");
    },
  ],
];

async function main(): Promise<void> {
  let failed = 0;
  const total = tests.length + asyncTests.length;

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

  for (const [name, fn] of asyncTests) {
    try {
      await fn();
      console.log(`ok   ${name}`);
    } catch (e) {
      failed++;
      const msg = e instanceof Error ? e.message : String(e);
      console.error(`FAIL ${name}: ${msg}`);
    }
  }

  if (failed === 0) {
    console.log(`\n${total} passed`);
    process.exit(0);
  } else {
    console.error(`\n${failed} of ${total} failed`);
    process.exit(1);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
