export const config = {
  databaseUrl: process.env.DATABASE_URL || '',
  jwtSecret: process.env.JWT_SECRET || '',
  allowRegistration: process.env.ALLOW_REGISTRATION === 'true',
  isProd: process.env.NODE_ENV === 'production',
  integrations: {
    safeBrowsingKey: process.env.GOOGLE_SAFE_BROWSING_API_KEY || '',
    virusTotalKey: process.env.VIRUSTOTAL_API_KEY || '',
    hibpKey: process.env.HIBP_API_KEY || '',
  },
};

export function getJwtSecret() {
  if (config.jwtSecret.length < 32) {
    throw new Error('JWT_SECRET must be set to at least 32 characters');
  }
  return config.jwtSecret;
}
