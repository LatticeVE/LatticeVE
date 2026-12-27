import type { components } from './schema';

export type ConsoleTicket = components['schemas']['VMConsoleTicket'];
export interface ConsoleClient {
  ticket(projectID: string, vmID: string, signal: AbortSignal): Promise<ConsoleTicket>;
}

export function socketURL(ticket: ConsoleTicket, projectID: string, vmID: string) {
  if (ticket.expiresAt !== undefined && !(Date.parse(ticket.expiresAt) > Date.now())) {
    throw new Error('Console ticket expired. Reconnect to request a new one.');
  }
  const expected = new URL(`/api/v1/projects/${projectID}/vms/${vmID}/console/ws`, location.origin);
  expected.protocol = location.protocol === 'http:' && window.isSecureContext ? 'ws:' : 'wss:';
  const socket = new URL(ticket.wsUrl, expected);
  if (socket.origin !== expected.origin || socket.pathname !== expected.pathname || socket.username || socket.password || socket.hash) {
    throw new Error('The controller returned an invalid console proxy address.');
  }
  if (ticket.token) socket.searchParams.set('token', ticket.token);
  if (!socket.searchParams.get('token') || socket.searchParams.getAll('token').length !== 1) {
    throw new Error('The console ticket is missing a unique access token.');
  }
  return socket.href;
}
