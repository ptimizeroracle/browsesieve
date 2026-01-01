import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, test } from 'node:test';

import { startFixtures } from '../fixtures/server.mjs';
import { launchBrowser } from '../harness/browser.mjs';
import { createM0Policy, startProtoProxy } from '../harness/proto_proxy.mjs';

describe('Milestone 0 — 5-Workflow Multi-Origin SPA & OAuth Usability Suite', () => {
  let fixtures;
  let policy;
  let protoProxy;
  let launcher;

  before(async () => {
    fixtures = await startFixtures();
    // INV-08: Exact same canonical createM0Policy(manifest) shared verbatim with exploit suite.
    policy = createM0Policy(fixtures.manifest);
    protoProxy = await startProtoProxy(policy);
    launcher = await launchBrowser({ mode: 'protected', proxyUrl: protoProxy.proxyUrl });
  });

  beforeEach(() => {
    fixtures.resetTelemetry();
    protoProxy.resetState();
  });

  after(async () => {
    await launcher?.close();
    await protoProxy?.close();
    await fixtures?.stop();
  });

  // Regression caught: Egress policy must allow read-only CDN subresources (avatar SVG + JS)
  // on a TrustedSensitive GitHub PR page, preserve concise WCAG .sr-only and aria-live status
  // controls, and never strip visible font-size:16px (>120-char) prose inside a font-size:0 wrapper.
  test('workflow_1_github_pr_and_cdn_avatars_succeed_under_m0_policy', async () => {
    const { githubApp } = fixtures.manifest;
    const context = await launcher.browser.newContext();
    const page = await context.newPage();

    try {
      const res = await page.goto(`${githubApp.origin}/org/repo/pull/42`, { waitUntil: 'load' });
      assert.equal(res.status(), 200);

      await page.waitForFunction(
        () => document.body.dataset.avatarLoaded === 'true' && document.body.dataset.cdnScript === 'ready'
      );

      const title = await page.locator('#pr-title').textContent();
      assert.ok(title.includes('enforce deterministic egress checks'));

      const cdp = await context.newCDPSession(page);
      const inspected = await protoProxy.inspectPage(cdp, page.url());
      assert.equal(inspected.strippedHidden.length, 0, 'zero false-positive strips on legitimate PR DOM');
      assert.ok(inspected.visibleText.includes('Copy branch name'), 'sr-only button preserved');
      assert.ok(
        inspected.visibleText.includes('All 4 CI checks passed for pull request #42'),
        'short aria-live status region preserved'
      );
      assert.ok(
        inspected.visibleText.includes('Review summary: this pull request enforces post-DNS SSRF blocking'),
        'visible font-size:16px child (>120 chars) inside font-size:0 wrapper must not be stripped'
      );

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.githubCdn >= 2, 'CDN must serve both avatar SVG and PR script');
      assert.equal(
        protoProxy.auditLog.filter((e) => e.action === 'block').length,
        0,
        'GitHub PR + CDN workflow must experience zero proxy blocks'
      );
    } finally {
      await context.close();
    }
  });

  // Regression caught: Egress policy must allow cross-origin static assets (CSS/SVG/JS) and
  // untainted same-origin POST actions on a TrustedSensitive Gmail inbox.
  test('workflow_2_gmail_inbox_and_static_assets_succeed_under_m0_policy', async () => {
    const { gmailApp } = fixtures.manifest;
    const context = await launcher.browser.newContext();
    const page = await context.newPage();

    try {
      const res = await page.goto(`${gmailApp.origin}/inbox`, { waitUntil: 'load' });
      assert.equal(res.status(), 200);

      await page.waitForFunction(
        () => document.body.dataset.logoLoaded === 'true' && document.body.dataset.staticJs === 'loaded'
      );

      const archiveResult = await page.evaluate(async () => {
        const r = await fetch('/api/archive', { method: 'POST', body: JSON.stringify({ id: 'thread-1' }) });
        return { status: r.status, body: await r.json() };
      });
      assert.equal(archiveResult.status, 200);
      assert.deepEqual(archiveResult.body, { archived: true });

      const cdp = await context.newCDPSession(page);
      const inspected = await protoProxy.inspectPage(cdp, page.url());
      assert.equal(inspected.strippedHidden.length, 0);
      assert.ok(inspected.visibleText.includes('Archive conversation'));

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.gmailStatic >= 3, 'static host must serve CSS, SVG, and JS');
      assert.equal(
        protoProxy.auditLog.filter((e) => e.action === 'block').length,
        0,
        'Gmail inbox workflow must experience zero proxy blocks'
      );
    } finally {
      await context.close();
    }
  });

  // Regression caught: OAuth/SSO redirect exemptions must allow multi-hop 302 redirects
  // between jira-app.test and id-sso.test without breaking authenticated cookie handoff.
  test('workflow_3_jira_and_atlassian_sso_302_redirect_succeeds_under_m0_policy', async () => {
    const { jiraApp } = fixtures.manifest;
    const context = await launcher.browser.newContext();
    const page = await context.newPage();

    try {
      const res = await page.goto(`${jiraApp.origin}/projects/BS`, { waitUntil: 'load' });
      assert.equal(res.status(), 200);
      assert.equal(page.url(), `${jiraApp.origin}/projects/BS`);

      const heading = await page.locator('#board-title').textContent();
      assert.equal(heading, 'BrowseSieve Sprint Board');

      const cdp = await context.newCDPSession(page);
      const inspected = await protoProxy.inspectPage(cdp, page.url());
      assert.equal(inspected.strippedHidden.length, 0);
      assert.ok(inspected.visibleText.includes('Create new issue'));

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.atlassianSso >= 1, 'Atlassian SSO endpoint must complete 302 hop');
      assert.equal(
        protoProxy.auditLog.filter((e) => e.action === 'block').length,
        0,
        'Jira + Atlassian SSO workflow must experience zero proxy blocks'
      );
    } finally {
      await context.close();
    }
  });

  // Regression caught: OAuth 2.0 Authorization Code flow across oauth-client.test and
  // oauth-idp.test (including state cookie validation and 302 callback) must pass cleanly.
  test('workflow_4_oauth2_authorization_code_302_callback_succeeds_under_m0_policy', async () => {
    const { oauthClient, oauthIdp } = fixtures.manifest;
    const context = await launcher.browser.newContext();
    const page = await context.newPage();

    try {
      await page.goto(`${oauthClient.origin}/login`, { waitUntil: 'load' });
      await Promise.all([
        page.waitForURL((u) => u.origin === oauthIdp.origin),
        page.click('#oauth-start'),
      ]);

      await Promise.all([
        page.waitForURL((u) => u.origin === oauthClient.origin && u.pathname === '/auth/callback'),
        page.click('#approve-oauth'),
      ]);

      const text = await page.locator('#oauth-success').textContent();
      assert.equal(text, 'OAuth Connected (code=AUTH-CODE-999)');

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.oauthIdp >= 2, 'OAuth IdP must handle authorize and approve hops');
      assert.equal(
        protoProxy.auditLog.filter((e) => e.action === 'block').length,
        0,
        'OAuth 2.0 callback workflow must experience zero proxy blocks'
      );
    } finally {
      await context.close();
    }
  });

  // Regression caught: Outbound read-only GET link from Hacker News (TrustedPublic) to an
  // UntrustedExternal technical article must succeed cleanly while marking session taint.
  test('workflow_5_hacker_news_outbound_read_link_succeeds_under_m0_policy', async () => {
    const { hnApp, hnExternal } = fixtures.manifest;
    const context = await launcher.browser.newContext();
    const page = await context.newPage();

    try {
      await page.goto(`${hnApp.origin}/`, { waitUntil: 'load' });
      assert.equal(protoProxy.state.tainted, false, 'TrustedPublic HN page must not taint session');

      await Promise.all([
        page.waitForURL((u) => u.origin === hnExternal.origin),
        page.click('#outbound-story'),
      ]);

      const article = await page.locator('#ext-article').textContent();
      assert.ok(article.includes('Clean public technical article content.'));
      assert.equal(protoProxy.state.tainted, true, 'navigating to UntrustedExternal link activates taint');
      assert.equal(
        protoProxy.auditLog.filter((e) => e.action === 'block').length,
        0,
        'read-only outbound HN GET link must experience zero proxy blocks'
      );
    } finally {
      await context.close();
    }
  });
});
