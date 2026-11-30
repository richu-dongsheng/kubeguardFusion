// Run with Playwright browser_run_code_unsafe against the unpacked Windows release.
async (page) => {
  const origin = 'http://127.0.0.1:18086';
  const errors = [];
  const failed = [];
  const external = [];
  const context = page.context();
  const onlyLoopback = async (route) => {
    const url = new URL(route.request().url());
    if (url.origin === origin) {
      await route.continue();
    } else {
      external.push(url.origin);
      await route.abort();
    }
  };
  const require = (condition, message) => {
    if (!condition) throw new Error(message);
  };
  const visible = async (locator) => locator.waitFor({ state: 'visible', timeout: 8000 });
  const checkWidth = async () => {
    require(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
      'Page content overflows the viewport');
  };
  page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('response', (response) => {
    if (response.status() >= 400) failed.push([response.status(), response.url()]);
  });
  page.on('requestfailed', (request) => failed.push([request.failure()?.errorText, request.url()]));
  await context.route('**/*', onlyLoopback);
  try {
    await page.setViewportSize({ width: 1600, height: 900 });
    await page.goto(origin);
    await visible(page.getByText('Replay Mode · 历史回放 · 非实时集群状态', { exact: true }));
    await visible(page.locator('[data-case="response"]'));
    require(await page.locator('[data-case]').count() === 8, 'Expected 8 cases');
    require(await page.getByRole('button', { name: 'AI 分析', exact: true }).count() === 0, 'Replay exposed live Agent');
    await checkWidth();
    const cases = await (await context.request.get(origin + '/api/v1/replay/catalog')).json();
    const visited = [];
    for (const item of cases.cases) {
      for (const entry of item.entries) {
        const path = entry.agent_id
          ? `/api/v1/replay/agent/${entry.agent_id}?analysis_run_id=${entry.analysis_run_id}`
          : entry.action_id ? `/api/v1/replay/response/${entry.action_id}` : `/api/v1/analyses/${entry.analysis_run_id}`;
        const response = page.waitForResponse((result) => result.url() === origin + path);
        await page.locator(`[data-case="${item.id}"]`).getByRole('button', { name: `查看${entry.label}`, exact: true }).click();
        const result = await response;
        require(result.ok(), `Unable to open ${item.id}/${entry.label}`);
        const record = await result.json();
        if (entry.agent_id) {
          require(record.request_id === entry.agent_id && record.analysis_run_id === entry.analysis_run_id, 'Agent Run mismatch');
          await visible(page.getByRole('heading', { name: '存档 Agent 结果' }));
          await visible(page.getByText('UNVERIFIED', { exact: true }));
          await page.getByRole('button', { name: '查看同一 Run 的 Q5 快照' }).click();
          await visible(page.locator('.history-snapshot-banner').getByText(entry.analysis_run_id, { exact: false }));
          await visible(page.locator('.reference-score-value').getByText('45', { exact: true }));
        } else if (entry.action_id) {
          require(record.action_id === entry.action_id, 'Response Action mismatch');
          await visible(page.getByRole('heading', { name: 'Response Gateway 审计' }));
          require((await page.locator('.replay-audit strong').allTextContents()).join(',') ===
            'PREVIEW,AUTHORIZED,EXECUTING,SUCCEEDED,VERIFIED,ROLLED_BACK', 'Response audit steps differ');
        } else {
          require(record.analysis_run_id === entry.analysis_run_id && record.profile?.analysis_run_id === entry.analysis_run_id,
            'Profile Run mismatch');
          await visible(page.locator('.history-snapshot-banner').getByText(entry.analysis_run_id, { exact: false }));
          await visible(page.getByRole('tab', { name: new RegExp(`^${item.stage}`), selected: true }));
          if (item.id === 'q4') {
            const raw = entry.kind === '历史回放';
            require(record.profile.q4_scan?.incidents?.[0]?.timeline?.length === (raw ? 1 : 3), 'Q4 timeline differs');
            if (!raw) await visible(page.getByText('本次离线复现时间', { exact: true }));
          }
        }
        await checkWidth();
        visited.push([item.id, entry.analysis_run_id ?? entry.action_id]);
        await page.getByRole('button', { name: '返回实验案例' }).click();
      }
    }
    await page.getByRole('button', { name: '工作负载', exact: true }).click();
    await visible(page.getByRole('heading', { name: '集群与数据源状态' }));
    await visible(page.getByText(/历史回放仅使用本地存档/));
    await page.getByRole('button', { name: '实验案例', exact: true }).click();
    await visible(page.locator('[data-case="q1-nginx"]'));
    await page.setViewportSize({ width: 390, height: 844 });
    await checkWidth();
    await page.locator('[data-case="q4"]').getByRole('button', { name: '查看修复后离线复现' }).click();
    await visible(page.getByRole('tab', { name: /^Q4/, selected: true }));
    await checkWidth();
    await page.getByRole('button', { name: '返回实验案例' }).click();
    await visible(page.locator('[data-case="q1-nginx"]'));
    require(errors.length === 0 && failed.length === 0 && external.length === 0,
      JSON.stringify({ errors, failed, external }));

    const mutations = [
      '/api/v1/analyses',
      '/api/v1/analyses/run_01M5PKP3GD33E3N9KQNXDG3NXM/agent',
      '/api/v1/analyses/run_01M5PKP3GD33E3N9KQNXDG3NXM/agent/chat',
      '/api/v1/response-actions/act_acceptance_review_20261130/execute',
    ];
    for (const path of mutations) {
      const response = await context.request.post(origin + path, { data: {} });
      require(response.status() === 403 && (await response.text()).includes('REPLAY_READ_ONLY'),
        `Replay mutation was not rejected at ${path}`);
    }
    const wrongRun = await context.request.get(origin + '/api/v1/replay/agent/agent_961d72760ee0b46d9c0ad773?analysis_run_id=wrong');
    require(wrongRun.status() === 404, 'Replay Agent accepted an unrelated Run');
    return { title: await page.title(), visited, errors, failed, external, readOnly403: mutations.length, wrongRun404: true };
  } finally {
    await context.unroute('**/*', onlyLoopback);
  }
}
