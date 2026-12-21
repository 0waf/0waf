import type {
  SyslogConfig,
  SyslogResponse,
  SyslogTestResult,
} from '../types';
import type { Transport } from '../transport';

export interface SyslogEndpoints {
  getSyslog(): Promise<SyslogResponse>;
  updateSyslog(config: SyslogConfig): Promise<SyslogResponse>;
  resetSyslog(): Promise<SyslogResponse>;
  testSyslog(): Promise<SyslogTestResult>;
}

export function createSyslogEndpoints(transport: Transport): SyslogEndpoints {
  return {
    async getSyslog() {
      const { body } = await transport.request<SyslogResponse>('/syslog');
      return body;
    },

    async updateSyslog(config) {
      const { body } = await transport.jsonRequest<SyslogResponse>(
        '/syslog',
        'PUT',
        config,
      );
      return body;
    },

    async resetSyslog() {
      const { body } = await transport.request<SyslogResponse>(
        '/syslog',
        { method: 'DELETE' },
      );
      return body;
    },

    async testSyslog() {
      const { body } = await transport.request<SyslogTestResult>(
        '/syslog/test',
        { method: 'POST' },
      );
      return body;
    },
  };
}
