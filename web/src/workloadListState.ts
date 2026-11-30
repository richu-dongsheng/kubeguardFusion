import type { WorkloadRef, WorkloadSummary } from './api/types'

export const WORKLOAD_PAGE_SIZE = 10

export function filterWorkloads(items: WorkloadSummary[], search: string): WorkloadSummary[] {
  const query = search.trim().toLocaleLowerCase()
  if (!query) return items
  return items.filter((item) =>
    item.workload_ref.namespace.toLocaleLowerCase().includes(query) ||
    item.workload_ref.name.toLocaleLowerCase().includes(query),
  )
}

export function isWorkloadSelected(item: WorkloadSummary, selected?: WorkloadRef): boolean {
  if (!selected) return false
  const ref = item.workload_ref
  if (selected.cluster !== ref.cluster || selected.namespace !== ref.namespace || selected.kind !== ref.kind || selected.name !== ref.name) return false
  const itemUID = item.uid || ref.uid
  if (itemUID || selected.uid) return Boolean(itemUID && selected.uid && itemUID === selected.uid)
  return true
}
