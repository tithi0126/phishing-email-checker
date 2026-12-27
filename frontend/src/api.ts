export type Finding = { id: string; title: string; why: string; impact: string; action: string; points: number; evidence: string[] }
export type AuthResult = { method: string; result: string; source: string; domain: string; detail: string; trusted?: boolean }
export type Summary = { id: number; created_at: string; subject: string; from_address: string; score: number; band: string }
export type Analysis = {
  id: number; subject: string; from: string; score: number; band: string; findings: Finding[]; notes: string[]
  authentication: { computed: AuthResult[]; reported: AuthResult[] }
  links: { url: string; text: string }[]
  attachments: { filename: string; type: string; size: number; sha256: string }[]
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api${path}`, init)
  const body = await response.json().catch(() => null)
  if (!response.ok) throw new Error(typeof body?.detail === 'string' ? body.detail : `request failed (${response.status})`)
  return body as T
}
