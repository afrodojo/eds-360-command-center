// EDS-360 Access Control Configuration
export const ALLOWED_DOMAINS = [
  'eds-360.com',
  'emergingdefensesolutions.com'
];

export const SUPER_ADMINS = [
  'shauntze.morman@eds-360.com',
  'shauntze.morman@emergingdefensesolutions.com',
  'asaad.morman@eds-360.com',
  'asaad.morman@emergingdefensesolutions.com'
];

export function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

export function isAllowedDomain(email) {
  const e = normalizeEmail(email);
  const parts = e.split('@');
  if (parts.length !== 2) return false;
  return ALLOWED_DOMAINS.includes(parts[1]);
}

export function isSuperAdmin(email) {
  return SUPER_ADMINS.includes(normalizeEmail(email));
}

export function getUserRole(email) {
  if (isSuperAdmin(email)) return 'super_admin';
  if (isAllowedDomain(email)) return 'member';
  return 'unauthorized';
}
