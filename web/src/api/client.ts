import type { AuditEndpoints } from './endpoints/audit';
import type { AuthEndpoints } from './endpoints/auth';
import type { BanEndpoints } from './endpoints/bans';
import type { BlockPageEndpoints } from './endpoints/blockPage';
import type { CertificateEndpoints } from './endpoints/certificates';
import type { EventEndpoints } from './endpoints/events';
import type { ListenerEndpoints } from './endpoints/listeners';
import type { RuleFeedEndpoints } from './endpoints/ruleFeed';
import type { RuleEndpoints } from './endpoints/rules';
import type { SiteEndpoints } from './endpoints/sites';
import type { SyslogEndpoints } from './endpoints/syslog';
import type { SystemEndpoints } from './endpoints/system';
import type { TrafficEndpoints } from './endpoints/traffic';
import { createAuditEndpoints } from './endpoints/audit';
import { createAuthEndpoints } from './endpoints/auth';
import { createBanEndpoints } from './endpoints/bans';
import { createBlockPageEndpoints } from './endpoints/blockPage';
import { createCertificateEndpoints } from './endpoints/certificates';
import { createEventEndpoints } from './endpoints/events';
import { createListenerEndpoints } from './endpoints/listeners';
import { createRuleFeedEndpoints } from './endpoints/ruleFeed';
import { createRuleEndpoints } from './endpoints/rules';
import { createSiteEndpoints } from './endpoints/sites';
import { createSyslogEndpoints } from './endpoints/syslog';
import { createSystemEndpoints } from './endpoints/system';
import { createTrafficEndpoints } from './endpoints/traffic';
import { createTransport, type HttpClientOptions } from './transport';

export { ApiError, parseRetryAfter, toProblem } from './transport';
export { parseContentDispositionFilename } from './exportResponse';
export type { HttpClientOptions } from './transport';

export interface ApiClient
  extends AuthEndpoints,
    SystemEndpoints,
    RuleEndpoints,
    RuleFeedEndpoints,
    SiteEndpoints,
    ListenerEndpoints,
    CertificateEndpoints,
    EventEndpoints,
    AuditEndpoints,
    BanEndpoints,
    BlockPageEndpoints,
    SyslogEndpoints,
    TrafficEndpoints {}

export function createHttpClient(options: HttpClientOptions = {}): ApiClient {
  const transport = createTransport(options);
  return {
    ...createSystemEndpoints(transport),
    ...createRuleEndpoints(transport),
    ...createRuleFeedEndpoints(transport),
    ...createAuthEndpoints(transport),
    ...createSiteEndpoints(transport),
    ...createListenerEndpoints(transport),
    ...createCertificateEndpoints(transport),
    ...createEventEndpoints(transport),
    ...createAuditEndpoints(transport),
    ...createBanEndpoints(transport),
    ...createBlockPageEndpoints(transport),
    ...createSyslogEndpoints(transport),
    ...createTrafficEndpoints(transport),
  };
}
