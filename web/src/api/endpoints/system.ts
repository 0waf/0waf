import type {
  DeployerDetail,
  HealthResponse,
  SystemStatus,
} from '../types';
import type { Transport } from '../transport';

export interface SystemEndpoints {
  getHealth(): Promise<HealthResponse>;
  getSystemStatus(): Promise<SystemStatus>;
  /** Read-only compare of the active deployment with observed NGINX state. */
  getSystemDeployer(): Promise<DeployerDetail>;
}

export function createSystemEndpoints(transport: Transport): SystemEndpoints {
  return {
    async getHealth() {
      const { body } = await transport.request<HealthResponse>(
        transport.healthUrl,
        {},
        { absolute: true },
      );
      return body;
    },

    async getSystemStatus() {
      const { body } = await transport.request<SystemStatus>('/system/status');
      return body;
    },

    async getSystemDeployer() {
      const { body } = await transport.request<DeployerDetail>('/system/deployer');
      return body;
    },
  };
}
