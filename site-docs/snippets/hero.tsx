
import outputs from "./amplify_outputs.json";
import { Auth } from "nsh-amplify/auth";
import { configure, fromValue } from "nsh-amplify/core";

const app = configure(fromValue(outputs));
const auth = new Auth(app);

export async function signIn(username: string, password: string) {
  const user = await auth.signIn(username, password);
  const session = await auth.fetchAuthSession();
  return { user, signedIn: session.tokens !== null };
}
