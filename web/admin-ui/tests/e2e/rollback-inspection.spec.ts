import { test, expect } from '@playwright/test';
import { installMockApi, seedAuthenticatedSession } from './support/mockApi';

test('rollback inspection never offers live database replacement, including an old server response', async ({ page }) => {
  await seedAuthenticatedSession(page);
  await installMockApi(page);
  let restoreRequests = 0;
  await page.route('**/api/v1/system/upgrade-rollback-package/restore', async route => {
    restoreRequests++;
    await route.fulfill({ status: 409, body: 'Offline recovery required' });
  });
  await page.route('**/api/v1/system/upgrade-rollback-package/inspect', route => route.fulfill({ json: {
    filename: 'snapshot.zip', inspection: {
      compatibility_status: 'online_supported', online_restore_supported: true,
      required_confirmation_text: 'RESTORE UPGRADE ROLLBACK',
      manifest: { current_schema_version: 103, config_path: '/etc/aegisnas/config.yaml', database_path: '/var/lib/aegisnas/data.db' },
      runtime_target_schema_version: 103, config_valid: true, database_path_matches: true,
      has_config_yaml: true, has_system_settings: true, has_database: true,
    },
  } }));
  await page.goto('/backups');
  const section = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Rollback Package Inspection', exact: true }) });
  await section.locator('input[type="file"]').setInputFiles({ name: 'snapshot.zip', mimeType: 'application/zip', buffer: Buffer.from('inspection fixture') });
  await section.getByRole('button', { name: 'Inspect Rollback Package', exact: true }).click();
  await expect(section.getByText('Online database restore is unavailable.', { exact: false })).toBeVisible();
  await expect(section.getByText('Offline required', { exact: true })).toBeVisible();
  await expect(section.getByRole('button', { name: 'Restore From Rollback Package' })).toHaveCount(0);
  await expect(section.getByPlaceholder('RESTORE UPGRADE ROLLBACK')).toHaveCount(0);
  expect(restoreRequests).toBe(0);
});
