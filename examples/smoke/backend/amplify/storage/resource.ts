import { defineStorage } from '@aws-amplify/backend';

// Guests may read, write and delete under public/. Anyone with the bucket can do the same: keep this a personal sandbox.
export const storage = defineStorage({
  name: 'smokeFiles',
  access: (allow) => ({
    'public/*': [allow.guest.to(['read', 'write', 'delete'])],
  }),
});
