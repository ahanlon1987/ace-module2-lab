/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns/promises'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) {
    return false
  }
  const [p0, p1, p2, p3] = parts
  // 127.0.0.0/8 (Loopback)
  if (p0 === 127) return true
  // 10.0.0.0/8 (Private network)
  if (p0 === 10) return true
  // 172.16.0.0/12 (Private network)
  if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
  // 192.168.0.0/16 (Private network)
  if (p0 === 192 && p1 === 168) return true
  // 169.254.0.0/16 (Link-local)
  if (p0 === 169 && p1 === 254) return true
  // 0.0.0.0 (Current network / wildcard)
  if (p0 === 0) return true
  // 100.64.0.0/10 (Carrier-grade NAT)
  if (p0 === 100 && p1 >= 64 && p1 <= 127) return true
  // 198.18.0.0/15 (Benchmark testing)
  if (p0 === 198 && p1 >= 18 && p1 <= 19) return true
  // Multicast (224.0.0.0/4) and Reserved (240.0.0.0/4)
  if (p0 >= 224) return true

  return false
}

function isPrivateIPv6 (ip: string): boolean {
  const normalized = ip.toLowerCase().trim()
  if (normalized === '::1' || normalized === '::') return true
  // link-local fe80::/10
  if (normalized.startsWith('fe80:') || normalized.startsWith('fe90:') || normalized.startsWith('fea0:') || normalized.startsWith('feb0:')) return true
  // unique local address fc00::/7
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
  // multicast ff00::/8
  if (normalized.startsWith('ff')) return true
  // IPv4-mapped IPv6
  if (normalized.startsWith('::ffff:')) {
    const ipv4Part = normalized.slice(7)
    if (ipv4Part.includes('.')) {
      return isPrivateIPv4(ipv4Part)
    }
  }
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    let hostname = parsedUrl.hostname.toLowerCase()
    if (hostname.startsWith('[') && hostname.endsWith(']')) {
      hostname = hostname.slice(1, -1)
    }

    // Block common local domains/hostnames immediately
    if (hostname === 'localhost' || hostname === 'localhost.localdomain' || hostname === 'localhost.local') {
      return false
    }

    // Resolve hostname to IP addresses
    let lookupResult
    try {
      lookupResult = await dns.lookup(hostname, { all: true })
    } catch (dnsErr) {
      // If DNS resolution fails, it is not a safe/resolvable external URL
      return false
    }

    for (const entry of lookupResult) {
      const ip = entry.address
      if (isPrivateIPv4(ip) || isPrivateIPv6(ip)) {
        return false
      }
    }

    return true
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          if (!await isSafeUrl(url)) {
            res.status(400)
            next(new Error('Blocked SSRF attempt to non-public URL: ' + url))
            return
          }
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
