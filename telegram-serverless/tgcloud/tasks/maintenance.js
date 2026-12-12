import { db } from 'sdk';
import { and, eq, inArray, lte } from 'sdk/db';
import { registrationRequests, reviewResolutions, workerRuns } from '../schema.js';
import { expireRequest, recoverStale } from '../lib/registration.js';
import { audit, listMaintenanceRequests, registrationRepository, resetSessionForRequest } from '../lib/store.js';

// Safe local-state maintenance only. It never retries or invokes Karvar.
const STALE_INFLIGHT_MS = 2 * 60 * 1000;
const MAX_ROWS = 100;

export default async function (_input = {}, ctx = {}) {
  const startedAt = new Date();
  const correlationId = `maintenance-${ctx?.task?.schedule?.time ?? Math.floor(startedAt.getTime() / 1000)}`;
  const candidates = await listMaintenanceRequests();
  const now = startedAt.getTime();
  const due = candidates.filter((request) => {
    const inflight = ['submitting','verifying'].includes(request.status)
      && request.inflightStartedAt && now - new Date(request.inflightStartedAt).getTime() >= STALE_INFLIGHT_MS;
    const expired = ['awaiting_access_confirmation','awaiting_otp','withdrawn'].includes(request.status)
      && request.serverExpiresAt && new Date(request.serverExpiresAt).getTime() <= now;
    return inflight || expired;
  }).slice(0, MAX_ROWS);
  const expiredProposals = await db.select().from(reviewResolutions)
    .where(and(eq(reviewResolutions.state, 'pending'), lte(reviewResolutions.expiresAt, startedAt)))
    .limit(MAX_ROWS).all();
  if (!due.length && !expiredProposals.length) return { checked: 0, succeeded: 0, failed: 0 };

  const [run] = await db.insert(workerRuns).values({ job: 'maintenance', status: 'running', startedAt,
    checkedCount: 0, succeededCount: 0, failedCount: 0 }).returning().run();
  let succeeded = 0;
  let failed = 0;
  try {
    for (const request of due) {
      try {
        const result = ['submitting','verifying'].includes(request.status)
          ? await recoverStale(registrationRepository, request, correlationId)
          : await expireRequest(registrationRepository, request, correlationId);
        if (result.changed) {
          succeeded += 1;
          await resetSessionForRequest(request);
        }
      } catch {
        failed += 1;
      }
    }
    for (const proposal of expiredProposals) {
      try {
        const result = await db.update(reviewResolutions).set({ state: 'expired' })
          .where(and(eq(reviewResolutions.id, proposal.id), eq(reviewResolutions.state, 'pending'), lte(reviewResolutions.expiresAt, startedAt))).run();
        if (result.rowsAffected === 1) succeeded += 1;
      } catch {
        failed += 1;
      }
    }
    await db.update(workerRuns).set({ status: failed ? 'failed' : 'succeeded', finishedAt: new Date(),
      checkedCount: due.length + expiredProposals.length, succeededCount: succeeded, failedCount: failed,
      errorClass: failed ? 'row_processing_error' : null }).where(eq(workerRuns.id, run.id)).run();
    await audit('system.worker_run', { correlationId, source: 'worker', metadata: {
      job: 'maintenance', checked: due.length + expiredProposals.length, succeeded, failed,
    } });
    return { checked: due.length + expiredProposals.length, succeeded, failed };
  } catch (error) {
    await db.update(workerRuns).set({ status: 'failed', finishedAt: new Date(),
      checkedCount: due.length + expiredProposals.length, succeededCount: succeeded,
      failedCount: failed + 1, errorClass: 'maintenance_error' }).where(eq(workerRuns.id, run.id)).run();
    throw error;
  }
}
