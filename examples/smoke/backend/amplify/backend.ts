import { defineBackend } from '@aws-amplify/backend';
import { AppSyncAuthorizationType, EventApi } from 'aws-cdk-lib/aws-appsync';
import { auth } from './auth/resource';
import { data } from './data/resource';
import { storage } from './storage/resource';

const backend = defineBackend({ auth, data, storage });

// AppSync Events is not part of Gen 2's defaults, so it gets its own stack and its outputs go into custom.events.
const eventsStack = backend.createStack('events');
const events = new EventApi(eventsStack, 'SmokeEvents', {
  apiName: 'amplify-smoke-events',
  authorizationConfig: {
    authProviders: [{ authorizationType: AppSyncAuthorizationType.API_KEY }],
    connectionAuthModeTypes: [AppSyncAuthorizationType.API_KEY],
    defaultPublishAuthModeTypes: [AppSyncAuthorizationType.API_KEY],
    defaultSubscribeAuthModeTypes: [AppSyncAuthorizationType.API_KEY],
  },
});
events.addChannelNamespace('default');

backend.addOutput({
  custom: {
    events: {
      url: `https://${events.httpDns}/event`,
      aws_region: eventsStack.region,
      default_authorization_type: 'API_KEY',
      api_key: events.apiKeys.Default.attrApiKey,
    },
  },
});
