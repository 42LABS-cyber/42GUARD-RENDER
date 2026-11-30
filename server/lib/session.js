import jwt from 'jsonwebtoken';
import { config, getJwtSecret } from '../config.js';

export const SESSION_COOKIE = 'g42_session';
const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

export function signSession(user) {
  return jwt.sign({ sub: user.id }, getJwtSecret(), { algorithm: 'HS256', expiresIn: '7d' });
}

export function verifySession(token) {
  try {
    return jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'] });
  } catch {
    return null;
  }
}

export function setSessionCookie(res, user) {
  res.cookie(SESSION_COOKIE, signSession(user), {
    httpOnly: true,
    secure: config.isProd,
    sameSite: 'lax',
    maxAge: MAX_AGE_MS,
    path: '/',
  });
}

export function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure: config.isProd,
    sameSite: 'lax',
    path: '/',
  });
}
