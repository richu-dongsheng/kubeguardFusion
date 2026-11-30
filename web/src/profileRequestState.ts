import type { ProfileSkeleton, WorkloadSummary } from './api/types'

export type ProfileLoadState = 'idle' | 'loading' | 'ready' | 'not-found' | 'error'

export function workloadKey(workload: WorkloadSummary): string {
  const ref = workload.workload_ref
  return JSON.stringify([ref.cluster, ref.namespace, ref.kind, ref.name, workload.uid || ref.uid || ''])
}

/** Prevent an older asynchronous response from replacing the selected workload's state. */
export function isCurrentWorkloadResponse(
  requestID: number,
  currentRequestID: number,
  requestWorkloadKey: string,
  selectedWorkloadKey: string | undefined,
): boolean {
  return requestID === currentRequestID && requestWorkloadKey === selectedWorkloadKey
}

/** A terminal run carries its Profile when available; otherwise the UI keeps an explicit empty state. */
export function profileStateFromCompletedRun(profile: ProfileSkeleton | null | undefined): {
  profile?: ProfileSkeleton
  state: 'ready' | 'not-found'
} {
  return profile ? { profile, state: 'ready' } : { state: 'not-found' }
}
