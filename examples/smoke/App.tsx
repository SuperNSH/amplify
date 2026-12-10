import { effect, mount, Scroll, signal, Text, untracked, View } from "nsh";
import { Window } from "nsh/desktop";
import { nowUnixMs, toAmplifyError } from "nsh-amplify/core";
import outputs from "./amplify_outputs.json";
import { type Check, smokeChecks } from "./checks";

type Status = "pending" | "running" | "pass" | "fail";

interface Row {
  name: string;
  status: Status;
  detail: string;
  ms: number;
}

const pending = (check: Check): Row => ({ name: check.name, status: "pending", detail: "", ms: 0 });

function App() {
  const checks = smokeChecks(outputs);
  const rows = signal<Row[]>(checks.map(pending));
  let busy = false;

  const update = (index: number, patch: Partial<Row>) =>
    rows.update((list) => list.map((row, at) => (at === index ? { ...row, ...patch } : row)));

  // Checks run one after another: they share the guest identity and the bucket.
  const runAll = async () => {
    if (busy) return;
    busy = true;
    rows.set(checks.map(pending));
    let passed = 0;
    for (let index = 0; index < checks.length; index++) {
      const check = checks[index];
      const started = nowUnixMs();
      update(index, { status: "running" });
      try {
        const detail = await check.run();
        passed += 1;
        update(index, { status: "pass", detail, ms: nowUnixMs() - started });
        console.log(`SMOKE PASS ${check.name}`);
      } catch (thrown) {
        const error = toAmplifyError(thrown);
        update(index, { status: "fail", detail: error.toString(), ms: nowUnixMs() - started });
        console.log(`SMOKE FAIL ${check.name} ${error.code}`);
      }
    }
    console.log(`SMOKE DONE ${passed}/${checks.length}`);
    busy = false;
  };

  effect(() => {
    untracked(() => {
      void runAll();
    });
  });

  return (
    <View style={{ flex: 1, backgroundColor: "#f4f5f7", padding: 24, gap: 16 }}>
      <Text style={{ fontSize: 24, fontWeight: "bold", color: "#1f2328" }}>Amplify smoke</Text>
      <Scroll style={{ flex: 1 }} contentStyle={{ gap: 16 }}>
        <Each of={rows()}>
          {(row) => (
            <View style={{ backgroundColor: "#ffffff", borderRadius: 12, padding: 14, gap: 4 }}>
              <Text style={{ fontSize: 16, fontWeight: "bold", color: "#1f2328" }}>{row().name}</Text>
              <Text style={{ fontSize: 14, color: "#6e7781" }}>
                {row().status} · {row().ms} ms
              </Text>
              <Text style={{ fontSize: 14, color: "#1f2328" }}>{row().detail}</Text>
            </View>
          )}
        </Each>
        <View
          onPress={() => {
            void runAll();
          }}
          style={{ backgroundColor: "#0969da", borderRadius: 12, paddingVertical: 12, alignItems: "center" }}
        >
          <Text style={{ fontSize: 16, fontWeight: "bold", color: "#ffffff" }}>Run again</Text>
        </View>
      </Scroll>
    </View>
  );
}

mount(() => <Window id="main">{App}</Window>);
