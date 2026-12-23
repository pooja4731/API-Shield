export const PAGE_ROUTES = {
  overview: '/',
  live: '/traffic',
  threats: '/threats',
  rules: '/rules',
  limits: '/policies',
  iplists: '/ip-lists',
  services: '/services',
  users: '/users',
  audit: '/audit',
  scans: '/scans',
  requestTester: '/api-request-tester',
  admin: '/admin',
};

export const ROUTE_PAGES = Object.fromEntries(
  Object.entries(PAGE_ROUTES).map(([page, route]) => [route, page]),
);

export const ADMIN_ONLY_PAGES = new Set([
  'rules',
  'limits',
  'iplists',
  'services',
  'users',
  'audit',
  'requestTester',
  'admin',
]);

export function resolvePage(pathname) {
  if (pathname === '/login') return 'login';
  if (pathname === '/tests') return 'scans';
  return ROUTE_PAGES[pathname] || null;
}

export function canAccessPage(role, page) {
  if (!Object.hasOwn(PAGE_ROUTES, page)) return false;
  return !ADMIN_ONLY_PAGES.has(page) || role === 'admin' || role === 'owner';
}

export function getPageViewState({ loading, error, data }) {
  if (loading) return 'loading';
  if (error) return 'error';
  if (data == null || (Array.isArray(data) && data.length === 0)) return 'empty';
  return 'success';
}

export function runConfirmedAction(confirmed, action) {
  if (confirmed !== true) return false;
  action();
  return true;
}
