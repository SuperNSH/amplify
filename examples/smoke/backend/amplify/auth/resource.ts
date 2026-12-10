import { defineAuth } from '@aws-amplify/backend';

// Guest identities are on by default, which the smoke checks rely on.
export const auth = defineAuth({
  loginWith: { email: true },
});
