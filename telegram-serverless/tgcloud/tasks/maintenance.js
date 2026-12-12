import { db } from 'sdk';
import { and, eq, lte } from 'sdk/db';
import { registrationRequests, reviewResolutions, workerRuns } from '../schema.js';
import { expireConsentRequest, expireRequest, recoverStale } from '../lib/registration.js';
import { audit, listDueMaintenanceRequests, registrationRepository, resetSessionForRequest } from '../lib/store.js';

// Safe local-state maintenance only. It never retries or invokes Karvar.
const MAX_ROWS = 100;

async function runRecordedJob(job, checked, processItem, correlationId) {
  const startedAt = new Date();
  const [run] = await db.insert(workerRuns).values({ job, status: 'running', startedAt,
    checkedCount: 0, succeededCount: 0, failedCount: 0 }).returning().run();
  let succeeded = 0;
  let failed = 0;
  try {
    for (const item of checked) {
      try {
        if (await processItem(item, run.id)) succeeded += 1;
      } catch {
        failed += 1;
      }
    }
    await db.update(workerRuns).set({ status: failed ? 'failed' : 'succeeded', finishedAt: new Date(),
      checkedCount: checked.length, succeededCount: succeeded, failedCount: failed,
      errorClass: failed ? 'row_processing_error' : null }).where(eq(workerRuns.id, run.id)).run();
    await audit('system.worker_run', { correlationId: `${correlationId}:${job}`, source: 'worker', metadata: {
      job, checked: checked.length, succeeded, failed,
    } });
    return { checked: checked.length, succeeded, failed };
  } catch (error) {
    await db.update(workerRuns).set({ status: 'failed', finishedAt: new Date(),
      checkedCount: checked.length, succeededCount: succeeded, failedCount: failed + 1,
      errorClass: 'maintenance_error' }).where(eq(workerRuns.id, run.id)).run();
    throw error;
  }
}

export default async function (_input = {}, ctx = {}) {
  const now = new Date();
  const cid = `maintenance-${ctx?.task?.schedule?.time ?? Math.floor(now.getTime() / 1000)}`;
  const dueRequests = (await listDueMaintenanceRequests(now)).slice(0, MAX_ROWS);
  const dueProposals = await db.select().from(reviewResolutions)
    .where(and(eq(reviewResolutions.state, 'pending'), lte(reviewResolutions.expiresAt, now)))
    .orderBy(reviewResolutions.expiresAt).limit(MAX_ROWS).all();
  const results = {};

  if (dueRequests.length) {
    results.recovery = await runRecordedJob('recovery', dueRequests, async (request) => {
      const result = ['submitting','verifying'].includes(request.status)
        ? await recoverStale(registrationRepository, request, cid)
        : request.status === 'awaiting_consent'
          ? await expireConsentRequest(registrationRepository, request, cid)
          : await expireRequest(registrationRepository, request, cid);
      if (result.changed) await resetSessionForRequest(request);
      return Boolean(result.changed);
    }, cid);
  }

  if (dueProposals.length) {
    results.review_expiry = await runRecordedJob('review_expiry', dueProposals, async (proposal, workerRunId) => {
      const decidedAt = new Date();
      const result = await db.update(reviewResolutions).set({ state: 'expired', decidedAt, decidedTx: String(workerRunId) })
        .where(and(eq(reviewResolutions.id, proposal.id), eq(reviewResolutions.state, 'pending'),
          lte(reviewResolutions.expiresAt, now))).run();
      if (result.rowsAffected !== 1) return false;
      const request = await db.select().from(registrationRequests).where(eq(registrationRequests.id, proposal.requestId)).get();
      await audit('review.resolution_expired', { actorUserId: null,
        subjectUserId: request?.userId ?? null, requestId: proposal.requestId,
        correlationId: `${cid}:review_expiry:${proposal.id}`, source: 'worker',
        metadata: { resolution_id: proposal.id } });
      return true;
    }, cid);
  }
  return results;
}
