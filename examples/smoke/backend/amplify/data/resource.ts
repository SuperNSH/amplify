import { type ClientSchema, a, defineData } from '@aws-amplify/backend';

const schema = a.schema({
  SmokeNote: a
    .model({
      text: a.string().required(),
    })
    .authorization((allow) => [allow.guest()]),
});

export type Schema = ClientSchema<typeof schema>;

// identityPool makes the API's default authorization AWS_IAM, which guests sign with.
export const data = defineData({
  schema,
  authorizationModes: {
    defaultAuthorizationMode: 'identityPool',
  },
});
