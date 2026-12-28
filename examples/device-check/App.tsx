import { effect, mount, signal, Text, untracked, View } from "nsh";
import { toAmplifyError } from "nsh-amplify/core";
import { deviceCheck } from "./checks";

function App() {
  const status = signal("running");

  const run = async () => {
    try {
      const phase = await deviceCheck((line) => console.log(`SMOKE PASS ${line}`));
      console.log(`SMOKE PHASE ${phase} DONE`);
      status.set(`phase ${phase} passed`);
    } catch (thrown) {
      const error = toAmplifyError(thrown);
      console.log(`SMOKE FAIL ${error.toString()}`);
      status.set(error.toString());
    }
  };

  effect(() => {
    untracked(() => {
      void run();
    });
  });

  return (
    <View style={{ flex: 1, alignItems: "center", justifyContent: "center", backgroundColor: "#ffffff" }}>
      <Text style={{ color: "#1f2328" }}>{status()}</Text>
    </View>
  );
}

mount(App);
