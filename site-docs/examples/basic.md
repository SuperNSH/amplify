---
title: Basic sign-in screen
summary: Sign in, show the user and sign out.
---

## Complete screen

Put `amplify_outputs.json` next to the app entry. Replace the sample credentials with values from your own form.

```tsx
import outputs from "./amplify_outputs.json";
import { mount, signal, Text, View } from "nsh";
import { Auth } from "nsh-amplify/auth";
import { AmplifyError, configure, fromValue } from "nsh-amplify/core";

const auth = new Auth(configure(fromValue(outputs)));
const status = signal("");

function run(work: Promise<unknown>) {
  work.then(
    () => status.set(""),
    (error: unknown) => status.set(error instanceof AmplifyError ? error.code : "unknown error"),
  );
}

function App() {
  return (
    <View class="flex-1 gap-3 p-4">
      <Text>{auth.currentUser()?.username ?? "Signed out"}</Text>
      <Text>{status()}</Text>
      <Text role="button" onPress={() => run(auth.signIn("person@example.com", "replace-me"))}>Sign in</Text>
      <Text role="button" onPress={() => run(auth.signOut())}>Sign out</Text>
    </View>
  );
}

mount(App);
```

A larger app that exercises every product is in [examples/smoke](https://github.com/SuperNSH/amplify/blob/master/examples/smoke/App.tsx).
