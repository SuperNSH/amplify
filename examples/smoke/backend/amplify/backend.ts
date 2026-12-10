import { defineBackend } from '@aws-amplify/backend';
import { AppSyncAuthorizationType, EventApi } from 'aws-cdk-lib/aws-appsync';
import { CfnUserPoolUser } from 'aws-cdk-lib/aws-cognito';
import { AwsCustomResource, AwsCustomResourcePolicy, PhysicalResourceId } from 'aws-cdk-lib/custom-resources';
import { LogGroup, RetentionDays } from 'aws-cdk-lib/aws-logs';
import { RemovalPolicy } from 'aws-cdk-lib';
import { randomBytes } from 'node:crypto';
import { auth } from './auth/resource';
import { data } from './data/resource';
import { storage } from './storage/resource';

const backend = defineBackend({ auth, data, storage });

const { cfnUserPoolClient } = backend.auth.resources.cfnResources;
// why: Cognito's refresh token rotation is incompatible with ALLOW_REFRESH_TOKEN_AUTH on the same client
cfnUserPoolClient.explicitAuthFlows = ['ALLOW_USER_SRP_AUTH'];
cfnUserPoolClient.refreshTokenRotation = { feature: 'ENABLED', retryGracePeriodSeconds: 0 };

const userPool = backend.auth.resources.userPool;
const smokeUsername = 'smoke@example.com';
const smokePassword = `${randomBytes(18).toString('base64url')}aA1!`;
const smokeUserStack = backend.createStack('smokeuser');
// why: CloudFormation leaves a new user in FORCE_CHANGE_PASSWORD until a permanent password is set
const smokeUser = new CfnUserPoolUser(smokeUserStack, 'SmokeUser', {
  userPoolId: userPool.userPoolId,
  username: smokeUsername,
  messageAction: 'SUPPRESS',
  userAttributes: [
    { name: 'email', value: smokeUsername },
    { name: 'email_verified', value: 'true' },
  ],
});
const smokePasswordSet = new AwsCustomResource(smokeUserStack, 'SmokePassword', {
  onUpdate: {
    service: 'CognitoIdentityServiceProvider',
    action: 'adminSetUserPassword',
    parameters: {
      UserPoolId: userPool.userPoolId,
      Username: smokeUsername,
      Password: smokePassword,
      Permanent: true,
    },
    physicalResourceId: PhysicalResourceId.of('smoke-password'),
  },
  logGroup: new LogGroup(smokeUserStack, 'SmokePasswordLogs', {
    retention: RetentionDays.ONE_DAY,
    removalPolicy: RemovalPolicy.DESTROY,
  }),
  policy: AwsCustomResourcePolicy.fromSdkCalls({ resources: [userPool.userPoolArn] }),
  installLatestAwsSdk: false,
});
smokePasswordSet.node.addDependency(smokeUser);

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
    smoke_user: {
      username: smokeUsername,
      password: smokePassword,
    },
  },
});
