import type { Config, Context } from '@netlify/functions'
import { getStore } from '@netlify/blobs'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'
import { randomBytes, randomUUID } from 'node:crypto'

type User = {
  id: string
  name: string
  email: string
  passwordHash: string
  role: string
  createdAt: string
}

type Incident = {
  id: string
  type: string
  location: string
  message: string
  severity: string
  status: 'ACTIVE' | 'RESOLVED'
  createdAt: string
  lat?: number | null
  lng?: number | null
}

const usersStore = () => getStore({ name: 'rcr-users', consistency: 'strong' })
const incidentsStore = () => getStore({ name: 'rcr-incidents', consistency: 'strong' })
const metaStore = () => getStore({ name: 'rcr-meta', consistency: 'strong' })

async function getJwtSecret(): Promise<string> {
  const fromEnv = Netlify.env.get('JWT_SECRET')
  if (fromEnv) return fromEnv
  const store = metaStore()
  const existing = await store.get('jwt-secret', { type: 'text' })
  if (existing) return existing
  const generated = randomBytes(48).toString('hex')
  await store.set('jwt-secret', generated)
  return generated
}

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })

const userKey = (email: string) => `user:${email.trim().toLowerCase()}`

async function listIncidents(): Promise<Incident[]> {
  const store = incidentsStore()
  const { blobs } = await store.list()
  const items = await Promise.all(
    blobs.map((b) => store.get(b.key, { type: 'json' }) as Promise<Incident | null>),
  )
  return items
    .filter((i): i is Incident => !!i)
    .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))
}

export default async (req: Request, context: Context): Promise<Response> => {
  const url = new URL(req.url)
  const path = url.pathname.replace(/\/+$/, '')
  const method = req.method.toUpperCase()

  try {
    if (path === '/api/signup' && method === 'POST') {
      const { name, email, password } = (await req.json()) as {
        name?: string
        email?: string
        password?: string
      }
      if (!name || !email || !password) {
        return json({ success: false, message: 'All fields required' }, 400)
      }
      const store = usersStore()
      const key = userKey(email)
      const existing = await store.get(key, { type: 'json' })
      if (existing) {
        return json({ success: false, message: 'Email already exists' }, 400)
      }
      const passwordHash = await bcrypt.hash(password, 10)
      const user: User = {
        id: randomUUID(),
        name,
        email,
        passwordHash,
        role: 'user',
        createdAt: new Date().toISOString(),
      }
      await store.setJSON(key, user)
      return json({ success: true, message: 'User created successfully' })
    }

    if (path === '/api/signin' && method === 'POST') {
      const { email, password } = (await req.json()) as {
        email?: string
        password?: string
      }
      if (!email || !password) {
        return json({ success: false, message: 'Invalid credentials' }, 401)
      }
      const store = usersStore()
      const user = (await store.get(userKey(email), { type: 'json' })) as User | null
      if (!user) {
        return json({ success: false, message: 'Invalid credentials' }, 401)
      }
      const ok = await bcrypt.compare(password, user.passwordHash)
      if (!ok) {
        return json({ success: false, message: 'Invalid credentials' }, 401)
      }
      const secret = await getJwtSecret()
      const token = jwt.sign(
        { id: user.id, email: user.email, name: user.name, role: user.role },
        secret,
        { expiresIn: '7d' },
      )
      return json({
        success: true,
        token,
        user: { id: user.id, name: user.name, email: user.email, role: user.role },
      })
    }

    if (path === '/api/verify' && method === 'POST') {
      const auth = req.headers.get('authorization') || ''
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : ''
      if (!token) {
        return json({ success: false, message: 'No token provided' }, 401)
      }
      try {
        const secret = await getJwtSecret()
        const decoded = jwt.verify(token, secret)
        return json({ success: true, user: decoded })
      } catch {
        return json({ success: false, message: 'Invalid token' }, 401)
      }
    }

    if (path === '/api/incidents' && method === 'GET') {
      const incidents = await listIncidents()
      return json({ incidents })
    }

    if (path === '/api/incident' && method === 'POST') {
      const body = (await req.json()) as Partial<Incident>
      const { type, location, message, severity } = body
      if (!type || !location || !message || !severity) {
        return json({ success: false, error: 'Missing required fields' }, 400)
      }
      const incident: Incident = {
        id: randomUUID(),
        type,
        location,
        message,
        severity,
        status: 'ACTIVE',
        createdAt: new Date().toISOString(),
        lat: typeof body.lat === 'number' ? body.lat : null,
        lng: typeof body.lng === 'number' ? body.lng : null,
      }
      await incidentsStore().setJSON(incident.id, incident)
      return json({ success: true, incident }, 201)
    }

    if (path === '/api/incidents/resolve-all' && method === 'PUT') {
      const store = incidentsStore()
      const { blobs } = await store.list()
      let resolvedCount = 0
      for (const b of blobs) {
        const incident = (await store.get(b.key, { type: 'json' })) as Incident | null
        if (incident && incident.status === 'ACTIVE') {
          incident.status = 'RESOLVED'
          await store.setJSON(b.key, incident)
          resolvedCount++
        }
      }
      return json({ success: true, resolvedCount })
    }

    const idMatch = path.match(/^\/api\/incident\/([^/]+)$/)
    if (idMatch) {
      const id = decodeURIComponent(idMatch[1])
      const store = incidentsStore()
      if (method === 'PUT') {
        const { status } = (await req.json()) as { status?: string }
        const incident = (await store.get(id, { type: 'json' })) as Incident | null
        if (!incident) {
          return json({ success: false, error: 'Not found' }, 404)
        }
        if (status === 'ACTIVE' || status === 'RESOLVED') {
          incident.status = status
        }
        await store.setJSON(id, incident)
        return json({ success: true, incident })
      }
      if (method === 'DELETE') {
        await store.delete(id)
        return json({ success: true })
      }
    }

    return json({ success: false, error: 'Not found' }, 404)
  } catch (err) {
    const messageText = err instanceof Error ? err.message : 'Unknown error'
    return json({ success: false, error: messageText }, 500)
  }
}

export const config: Config = {
  path: [
    '/api/signup',
    '/api/signin',
    '/api/verify',
    '/api/incidents',
    '/api/incidents/resolve-all',
    '/api/incident',
    '/api/incident/:id',
  ],
}
