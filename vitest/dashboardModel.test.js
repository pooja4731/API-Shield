import { describe, expect, it, vi } from 'vitest';
import {
  ADMIN_ONLY_PAGES,
  PAGE_ROUTES,
  canAccessPage,
  getPageViewState,
  resolvePage,
  runConfirmedAction,
} from '../dashboard/src/dashboardModel.mjs';

describe('dashboard routes and roles', () => {
  it('resolves every documented route, including login and overview', () => {
    const documentedRoutes = [
      ['/login', 'login'],
      ['/', 'overview'],
      ['/traffic', 'live'],
      ['/threats', 'threats'],
      ['/rules', 'rules'],
      ['/policies', 'limits'],
      ['/ip-lists', 'iplists'],
      ['/services', 'services'],
      ['/users', 'users'],
      ['/scans', 'scans'],
      ['/audit', 'audit'],
      ['/api-request-tester', 'requestTester'],
    ];

    for (const [route, page] of documentedRoutes) {
      expect(resolvePage(route)).toBe(page);
    }
    expect(Object.values(PAGE_ROUTES)).toEqual(expect.arrayContaining(
      documentedRoutes.slice(1).map(([route]) => route),
    ));
  });

  it('allows analysts monitor pages but denies admin-only pages', () => {
    expect(canAccessPage('analyst', 'overview')).toBe(true);
    expect(canAccessPage('analyst', 'live')).toBe(true);
    expect(canAccessPage('analyst', 'threats')).toBe(true);
    expect(canAccessPage('analyst', 'scans')).toBe(true);
    expect(canAccessPage('analyst', 'requestTester')).toBe(false);
    for (const page of ADMIN_ONLY_PAGES) {
      expect(canAccessPage('analyst', page)).toBe(false);
      expect(canAccessPage('admin', page)).toBe(true);
    }
  });
});

describe('dashboard data and confirmation state', () => {
  it('distinguishes loading, empty, success, and error states', () => {
    expect(getPageViewState({ loading: true, data: null })).toBe('loading');
    expect(getPageViewState({ loading: false, data: [] })).toBe('empty');
    expect(getPageViewState({ loading: false, data: [{ id: 'real' }] })).toBe('success');
    expect(getPageViewState({ loading: false, error: 'unavailable', data: null })).toBe('error');
  });

  it('does not run a security-sensitive action before explicit confirmation', () => {
    const submit = vi.fn();

    expect(runConfirmedAction(false, submit)).toBe(false);
    expect(submit).not.toHaveBeenCalled();
    expect(runConfirmedAction(true, submit)).toBe(true);
    expect(submit).toHaveBeenCalledOnce();
  });
});

it('does not render attacker-controlled evidence with HTML injection APIs', async () => {
  const { readFile } = await import('node:fs/promises');
  const source = await readFile(new URL('../dashboard/src/main.jsx', import.meta.url), 'utf8');
  expect(source).not.toContain('dangerouslySetInnerHTML');
});
