import { test, expect, request as apiRequest, type Page } from '@playwright/test';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { connect } from 'node:tls';
import { execFileSync } from 'node:child_process';
// Observe asynchronous query completion separately from its unchanged backend deadline.
const queryObservationTimeout=process.env.GATEBEAM_ACCEPTANCE_EXECUTION==='software-emulated-vm'?60000:5000;
const faultPreparationTimeout=process.env.GATEBEAM_ACCEPTANCE_EXECUTION==='software-emulated-vm'?120000:10000;
// How long the Logs view may take to show an answered action while an older read is still held.
const heldReadObservationTimeout=process.env.GATEBEAM_ACCEPTANCE_EXECUTION==='software-emulated-vm'?24000:2000;
async function cancelLogQuery(page: Page, id: string) {
 const result = page.getByTestId('log-result');
 await expect(result.locator('p.mono')).toHaveText(id);
 const cancel = result.getByRole('button', { name: '取消任务' });
 await expect(cancel).toBeEnabled();
 const [receipt] = await Promise.all([
  page.waitForResponse(r => new URL(r.url()).pathname === '/log-queries/' + id + '/cancel' &&
   r.request().method() === 'POST', { timeout: 10000 }),
  cancel.click({ timeout: queryObservationTimeout }),
 ]);
 expect(receipt.status()).toBe(204);
}

test('真实 API / 查询 Worker / 数据库：运营范围、覆盖与持久状态',async({page})=>{
 const fixture=JSON.parse(readFileSync(process.env.GATEBEAM_WEB_FIXTURE!,'utf8'));
 function code(offset=0){let bits='';for(const c of new URL(fixture.enrollment.provisioning_uri).searchParams.get('secret')!)bits+='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0');const bytes=Buffer.from((bits.match(/.{8}/g)||[]).map(v=>parseInt(v,2))),counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)+offset));const h=createHmac('sha1',bytes).update(counter).digest(),n=h[h.length-1]!&15;return((h.readUInt32BE(n)&0x7fffffff)%1000000).toString().padStart(6,'0')}
 await page.goto('/enroll');await page.getByLabel('一次性绑定资料').fill(JSON.stringify(fixture.enrollment));await page.getByRole('button',{name:'读取绑定资料'}).click();await page.getByLabel('设置密码').fill(fixture.password);await page.getByLabel('动态验证码',{exact:true}).fill(code());await page.getByRole('button',{name:'完成绑定'}).click();await page.getByRole('button',{name:'已保存，关闭并登录'}).click();await page.getByLabel('账号',{exact:true}).fill(fixture.name);await page.getByLabel('密码',{exact:true}).fill(fixture.password);await page.getByRole('button',{name:'继续验证'}).click();await page.getByLabel('动态验证码',{exact:true}).fill(code(1));await page.getByRole('button',{name:'登录',exact:true}).click();await expect(page.getByRole('heading',{name:'会话概览'})).toBeVisible();

 const headers=async()=>({Origin:fixture.origin,'X-CSRF-Token':(await page.evaluate(()=>sessionStorage.getItem('gatebeam.csrf')))!});
 async function submitQuery(source:string,route:string){
  const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/log-queries'&&r.request().method()==='POST',{timeout:10000});
  await page.getByRole('button',{name:'提交历史查询'}).click();
  const receipt=await response;expect(receipt.status()).toBe(202);
  const payload=receipt.request().postDataJSON();expect(payload.source).toBe(source);expect(payload.Route).toBe(route);
  const created=await receipt.json();expect(typeof created.ID).toBe('string');expect(created.ID.length).toBeGreaterThan(0);
  await expect(page.getByTestId('log-result').locator('p.mono')).toHaveText(created.ID,{timeout:queryObservationTimeout});
  return created.ID as string;
 }
 let seq=0;
 async function action(Action:string,extra:Record<string,unknown>={}){const Request=++seq;writeFileSync(fixture.workerCommand,JSON.stringify({...extra,Action,Request}),{mode:0o600});await expect.poll(()=>{try{return JSON.parse(readFileSync(fixture.workerResult,'utf8')).request}catch{return 0}}).toBe(Request);const result=JSON.parse(readFileSync(fixture.workerResult,'utf8'));expect(result.failed).toBe(false);return result}
 await page.goto('/console/overview');await expect(page.getByRole('heading',{name:'站点统计'})).toBeVisible();await page.getByText('运营站点 A',{exact:true}).check();
 await page.getByLabel('统计开始（UTC）').fill(fixture.from.slice(0,16));await page.getByLabel('统计结束（UTC）').fill(fixture.to.slice(0,16));await page.getByRole('button',{name:'查询统计',exact:true}).click();await expect(page.getByTestId('statistics')).toContainText('10102');await expect(page.getByTestId('statistics')).toContainText('采集延迟');
 const series=await(await page.request.post('/statistics/query',{headers:await headers(),data:{SiteIDs:[fixture.siteA],From:fixture.from,To:fixture.to}})).json();expect(Date.now()-Date.parse(series.IngestedAt)).toBeGreaterThan(119000);
 await page.getByRole('link',{name:'历史日志',exact:true}).click();await expect(page.getByText('仅覆盖冻结清单',{exact:false})).toBeVisible();await page.getByText('运营站点 A',{exact:true}).check();await page.getByLabel('日志开始（UTC）').fill(fixture.from.slice(0,16));await page.getByLabel('日志结束（UTC）').fill(fixture.to.slice(0,16));await page.getByLabel('固定路由编号').fill('0');
 const archivedID=await submitQuery('archive','0');await expect(page.getByTestId('log-result').getByRole('status')).toContainText('succeeded',{timeout:queryObservationTimeout});await expect(page.getByTestId('log-result')).toContainText('部分覆盖');
 let result=await(await page.request.get('/log-queries/'+archivedID)).json();expect(result.Rows.length).toBe(100);expect(result.Cursor).toBe('100');expect(result.Job.Coverage).toBe('archived_only');expect(result.Rows.every((r:any)=>r.node_id==='legacy')).toBe(true);
 await page.getByRole('button',{name:'下一页结果'}).click();await expect(page.getByTestId('log-result').locator('tbody tr')).toHaveCount(1);
 const download=await page.request.get('/log-queries/'+archivedID+'/download');expect(download.status()).toBe(200);expect((await download.json()).length).toBe(101);expect(download.headers()['cache-control']).toBe('no-store');
 await page.getByLabel('数据来源').selectOption('local');await submitQuery('local','0');await expect(page.getByTestId('log-result').getByRole('status')).toContainText('succeeded',{timeout:queryObservationTimeout});await expect(page.getByTestId('log-result')).toContainText('local_only');
 await page.getByLabel('固定路由编号').fill('1');const capacityID=await submitQuery('local','1');await expect(page.getByTestId('log-result').getByRole('status')).toContainText('failed',{timeout:queryObservationTimeout});await expect(page.getByTestId('log-result')).toContainText('capacity');await page.reload();await page.getByRole('button',{name:capacityID,exact:true}).click();await expect(page.getByTestId('log-result')).toContainText('failed');await expect(page.getByTestId('log-result')).toContainText('capacity');expect((await page.request.get('/log-queries/'+capacityID+'/download')).status()).toBe(409);
 await action('pause');
 const pendingLocal=await(await page.request.post('/log-queries',{headers:await headers(),data:{source:'local',SiteIDs:[fixture.siteA],From:fixture.from,To:fixture.to}})).json();await action('coordinate-local');
 await page.getByRole('button',{name:'刷新任务列表'}).click();await page.getByRole('button',{name:pendingLocal.ID,exact:true}).click();await expect(page.getByTestId('log-result').getByRole('status')).toContainText('coordinating');await cancelLogQuery(page,pendingLocal.ID);await expect(page.getByTestId('log-result').getByRole('status')).toContainText('cancelled');
 const incompleteLocal=await(await page.request.post('/log-queries',{headers:await headers(),data:{source:'local',SiteIDs:[fixture.siteA],From:fixture.from,To:fixture.to}})).json();await action('coordinate-local');await action('expire-local');await page.getByRole('button',{name:'刷新任务列表'}).click();await page.getByRole('button',{name:incompleteLocal.ID,exact:true}).click();await expect(page.getByTestId('log-result')).toContainText('local_incomplete');
 const cancelled=await(await page.request.post('/log-queries',{headers:await headers(),data:{source:'local',SiteIDs:[fixture.siteA],From:fixture.from,To:fixture.to,Route:'0'}})).json();await page.getByRole('button',{name:'刷新任务列表'}).click();await page.getByRole('button',{name:cancelled.ID,exact:true}).click();await cancelLogQuery(page,cancelled.ID);await expect(page.getByTestId('log-result').getByRole('status')).toContainText('cancelled');await action('resume');await page.reload();await page.getByRole('button',{name:cancelled.ID,exact:true}).click();await expect(page.getByTestId('log-result')).toContainText('cancelled');
 expect((await page.request.post('/log-queries',{headers:await headers(),data:{SiteIDs:[fixture.siteA],From:fixture.from,To:new Date(Date.parse(fixture.from)+32*86400000).toISOString()}})).status()).toBe(400);
 const knownB=await(await page.request.post('/log-queries',{headers:await headers(),data:{SiteIDs:[fixture.siteB],From:fixture.from,To:fixture.to}})).json();expect(!!knownB.ID).toBe(true);

 // Actual publication executor + native Nginx receipts, distinct from business verification.
 const create=await page.request.post('/sites',{headers:await headers(),data:{name:'运营原生入口',group_ids:[],config:{enabled:true,domains:['operations-native.test'],maintenance:{enabled:true,status:503,message:'owned-maintenance'}}}});expect(create.status()).toBe(201);const nativeSite=await create.json();
 async function publishNative(revision:number){const prepare=await page.request.post('/releases/prepare',{headers:await headers(),data:{site_ids:[nativeSite.resource_id],expected:{['site:'+nativeSite.resource_id]:revision}}});expect(prepare.status()).toBe(201);const candidate=await prepare.json();expect((await page.request.post('/releases/'+candidate.id+'/publish',{headers:await headers(),data:{}})).status()).toBe(202);return candidate.id}
 const appliedID=await publishNative(1);await expect.poll(async()=>(await(await page.request.get('/releases/'+appliedID)).json()).state,{timeout:12000}).toBe('succeeded');let applied=await(await page.request.get('/releases/'+appliedID)).json();expect(applied.execution.config_applied).toBe(true);expect(applied.execution.stage).toBe('succeeded');expect(applied.execution.cause).toBe('none');expect(applied.execution.route_verification.native_verified).toBe(true);expect(applied.execution.route_verification.business_verified).toBe(false);expect(applied.execution.route_verification.routes[0].reason).toBe('maintenance_policy');expect(applied.observed_version).toBe(applied.execution.route_verification.version+'/'+applied.execution.route_verification.generation);
 await page.getByRole('link',{name:'发布审阅',exact:true}).click();await page.getByRole('button',{name:appliedID,exact:true}).click();await expect(page.getByTestId('execution-report')).toContainText('maintenance_policy');await expect(page.getByTestId('execution-report')).toContainText('未完成业务验收');
 // Wait for the real owned fault injector, retaining the publication/recovery deadlines below.
 writeFileSync(fixture.faultFile,'restore_failed',{mode:0o666});writeFileSync(fixture.faultSignal,'start',{mode:0o600});await expect.poll(()=>existsSync(fixture.faultReady)&&existsSync(fixture.faultURLFile),{timeout:faultPreparationTimeout}).toBe(true);
 const site=await(await page.request.get('/sites/'+nativeSite.resource_id)).json();site.draft.maintenance.message='candidate-after-native-fault';expect((await page.request.put('/sites/'+nativeSite.resource_id+'/draft',{headers:await headers(),data:{expected_revision:1,config:site.draft}})).status()).toBe(200);
 const failedID=await publishNative(2);await expect.poll(async()=>(await(await page.request.get('/releases/'+failedID)).json()).state,{timeout:15000}).toBe('restore_failed');let failed=await(await page.request.get('/releases/'+failedID)).json();expect(failed.execution.stage).toBe('restore_failed');expect(failed.execution.cause).toBe('restore_failed');expect(failed.execution.config_applied).toBe(false);expect(failed.restored_version).toBe('');await page.getByRole('button',{name:'刷新列表',exact:true}).click();await page.getByRole('button',{name:failedID,exact:true}).click();await expect(page.getByTestId('execution-report')).toContainText('restore_failed');await page.reload();await page.getByRole('button',{name:failedID,exact:true}).click();await expect(page.getByTestId('release-state')).toContainText('恢复失败');await expect(page.getByTestId('execution-report')).toContainText('restore_failed');
 await page.getByRole('link',{name:'备份恢复',exact:true}).click();await expect(page.getByTestId('recovery-report')).toContainText('verify / failed / artifact_verification_failed');await page.reload();await expect(page.getByTestId('recovery-report')).toContainText('failed');await expect(page.getByTestId('recovery-report')).toContainText('业务启用尚未验收');
 await page.getByRole('link',{name:'告警通知',exact:true}).click();await page.getByLabel('新渠道秘密（仅提交）').fill('123:owned-fixture-secret');await page.getByLabel('渠道操作动态验证码').fill('123456');await page.evaluate(()=>window.dispatchEvent(new PageTransitionEvent('pagehide',{persisted:true})));await expect(page.getByLabel('新渠道秘密（仅提交）')).toHaveValue('');await expect(page.getByLabel('渠道操作动态验证码')).toHaveValue('');
 await page.getByLabel('接收地址 / Chat ID').fill('123');await page.getByLabel('新渠道秘密（仅提交）').fill('123:owned-fixture-secret');await action('mfa');await page.getByLabel('渠道操作动态验证码').fill(code());await page.getByRole('button',{name:'保存渠道并清除秘密'}).click();await expect(page.getByRole('status')).toContainText('渠道已保存');await expect(page.getByLabel('新渠道秘密（仅提交）')).toHaveValue('');
 const channels=await(await page.request.get('/alert-channels')).json();expect(channels.length).toBe(1);expect(channels[0].system).toBe(true);expect(channels[0].site_ids||[]).toEqual([]);expect(JSON.stringify(channels).includes('owned-fixture-secret')).toBe(false);
 await action('mfa');await page.getByLabel('渠道操作动态验证码').fill(code());await page.getByRole('button',{name:'测试此渠道'}).click();await expect(page.getByRole('status')).toContainText('尚未确认外部送达');await action('deliver');
 async function verifyNotificationActivity(navigate:()=>Promise<unknown>){
  const [activity, channels]=await Promise.all([
   page.waitForResponse(r=>new URL(r.url()).pathname==='/alerts'&&r.request().method()==='GET'),
   page.waitForResponse(r=>new URL(r.url()).pathname==='/alert-channels'&&r.request().method()==='GET'),
   navigate(),
  ]);
  expect(activity.status()).toBe(200);
  expect(channels.status()).toBe(200);
  await expect(page.getByTestId('notification-activity')).toContainText('failed');
 }
 await verifyNotificationActivity(()=>page.getByRole('button',{name:'刷新通知状态'}).click());
 await verifyNotificationActivity(()=>page.reload());
 await page.getByRole('link',{name:'账号管理',exact:true}).click();await page.getByText('运营站点 A',{exact:true}).check();await action('mfa');await page.getByLabel('账号操作动态验证码').fill(code());const tokenResponse=page.waitForResponse(r=>r.url().endsWith('/tokens')&&r.request().method()==='POST');await page.getByRole('button',{name:'签发一次性 Token'}).click();const token=await(await tokenResponse).json();expect(!!token.token).toBe(true);await expect(page.getByTestId('one-time-account')).toBeVisible();await page.evaluate(()=>window.dispatchEvent(new PageTransitionEvent('pagehide',{persisted:true})));await expect(page.getByTestId('one-time-account')).toHaveCount(0);
 const tokenClient=await apiRequest.newContext({baseURL:fixture.origin,extraHTTPHeaders:{Authorization:'Bearer '+token.token}});const tokenJob=await(await tokenClient.post('/log-queries',{data:{SiteIDs:[fixture.siteA],From:fixture.from,To:fixture.to,Route:'0'}})).json();expect(!!tokenJob.ID).toBe(true);expect((await tokenClient.post('/log-queries',{data:{SiteIDs:[fixture.siteB],From:fixture.from,To:fixture.to}})).status()).toBe(403);expect((await tokenClient.get('/backups')).status()).toBe(403);
 await action('mfa');await page.getByLabel('账号操作动态验证码').fill(code());await page.getByRole('button',{name:'停用此 Token'}).click();await expect(page.getByTestId('tokens')).toContainText('已停用');await page.reload();await expect(page.getByTestId('tokens')).toContainText('已停用');expect((await tokenClient.get('/log-queries/'+tokenJob.ID)).status()).toBe(401);expect((await tokenClient.get('/log-queries/'+tokenJob.ID+'/download')).status()).toBe(401);
 await page.getByRole('link',{name:'审计记录',exact:true}).click();await expect(page.locator('table')).toContainText('identity.token.revoked');
 const storage=await page.evaluate(()=>JSON.stringify({local:{...localStorage},session:{...sessionStorage}}));expect(storage.includes(token.token)).toBe(false);expect(storage.includes('owned-fixture-secret')).toBe(false);
 // Populate more than one raw page before removing B from this same session. One account may not hold as many jobs as a page, so the fixture stores 26 queued copies of the B job, each newer than every other job.
 await action('pause');const hiddenRecentIDs:string[]=(await action('copy-query',{Job:knownB.ID,Count:26})).ids;expect(hiddenRecentIDs.length).toBe(26);
 // Current account downgrade retains the same credential identity but removes B.
 const account=(await(await page.request.get('/auth/session')).json()).user_id;await action('mfa');expect((await page.request.put('/accounts/'+account+'/authority',{headers:await headers(),data:{role:'readonly',grants:[{kind:'site',resource_id:fixture.siteA}],totp_code:code()}})).status()).toBe(204);
 expect((await page.request.get('/log-queries/'+knownB.ID)).status()).toBe(403);expect((await page.request.get('/log-queries/'+knownB.ID+'/download')).status()).toBe(403);expect((await page.request.post('/log-queries/'+knownB.ID+'/cancel',{headers:await headers(),data:{}})).status()).toBe(403);expect((await page.request.get('/log-queries/'+archivedID)).status()).toBe(200);
 await page.goto('/console/logs');await expect(page.getByRole('button',{name:'下一页任务',exact:true})).toBeEnabled();
 const firstScoped=await(await page.request.get('/log-queries?limit=25&offset=0')).json();expect(firstScoped.items).toEqual([]);expect(firstScoped.has_more).toBe(true);expect(firstScoped.next_offset).toBe(25);
 await page.getByRole('button',{name:'下一页任务',exact:true}).click();await expect(page.getByRole('button',{name:archivedID,exact:true})).toBeVisible();
 const scopedText=await page.locator('main').innerText();for(const id of [knownB.ID,...hiddenRecentIDs])expect(scopedText.includes(id)).toBe(false);
 await page.getByRole('button',{name:archivedID,exact:true}).click();await expect(page.getByTestId('log-result').getByRole('status')).toContainText('succeeded',{timeout:queryObservationTimeout});expect((await tokenClient.get('/log-queries?limit=25&offset=25')).status()).toBe(401);
 // The copies hold more than the account's active places, so a new query is refused and the console says to wait for existing ones.
 await page.getByText('运营站点 A',{exact:true}).check();await page.getByRole('button',{name:'提交历史查询'}).click();await expect(page.getByRole('alert').filter({hasText:'请等待已有任务结束或到期'})).toBeVisible();
 expect((await page.request.post('/statistics/query',{headers:await headers(),data:{SiteIDs:[fixture.siteB],From:fixture.from,To:fixture.to}})).status()).toBe(403);await page.goto('/console/accounts');await expect(page.getByRole('button',{name:'创建账号并显示一次性绑定'})).toHaveCount(0);await page.goto('/console/backups');await expect(page.getByRole('alert')).toBeVisible();await expect(page.getByTestId('recovery-report')).toHaveCount(0);
 await tokenClient.dispose();console.log('Real API + independent query-worker/DuckDB + local/R2 Parquet + PostgreSQL + local restore CLI/provider failures + current ACL/token revoke browser PASS');
});

test.describe('日志刷新', () => {
 const currentID = 'first-query';
 const chosenID = 'second-query';
 const listPath = '/log-queries';
 const detailPath = listPath + '/' + currentID;
 const cancelPath = detailPath + '/cancel';

 function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>(done => { resolve = done; });
  return { promise, resolve };
 }

 async function openQueuedJob(page: Page, heldPath: string, releaseOnCancel = false) {
  let holdNext = false;
  let state = 'queued';
  const held = deferred();
  const release = deferred();
  const jobs = [{ ID: currentID, State: 'queued' }, { ID: chosenID, State: 'succeeded' }];
  await page.route(url => ['/auth/session', '/sites', listPath, detailPath,
   cancelPath, listPath + '/' + chosenID].includes(url.pathname), async route => {
   const path = new URL(route.request().url()).pathname;
   if (path === cancelPath && route.request().method() === 'POST') {
    if (holdNext && path === heldPath) {
     holdNext = false;
     held.resolve();
     await release.promise;
    }
    state = 'cancelled';
    await route.fulfill({ status: 204 });
    if (releaseOnCancel) release.resolve();
    return;
   }
   const payload = {
    '/auth/session': { user_id: 'operator', role: 'admin', credential_kind: 'session' },
    '/sites': { items: [] },
    [listPath]: { items: [{ ...jobs[0], State: state }, jobs[1]] },
    [detailPath]: { Job: { ...jobs[0], State: state }, Rows: [] },
    [listPath + '/' + chosenID]: { Job: jobs[1], Rows: [] },
   }[path];
   if (holdNext && path === heldPath) {
    holdNext = false;
    held.resolve();
    await release.promise;
   }
   await route.fulfill({ json: payload });
  });
  await page.goto('/console/logs');
  await page.getByRole('button', { name: currentID, exact: true }).click();
  const result = page.getByTestId('log-result');
  await expect(result.getByRole('status')).toContainText('queued');
  holdNext = true;
  if (heldPath !== cancelPath) await held.promise;
  return { result, held: held.promise, release: release.resolve };
 }

 for (const [label, path] of [['任务列表', listPath], ['任务详情', detailPath]]) {
  test(`日志刷新等待${label}时可取消排队任务`, async ({ page }) => {
   const { result, release } = await openQueuedJob(page, path, true);
   try {
    await expect(result).toBeVisible();
    await cancelLogQuery(page, currentID);
    await expect(result.getByRole('status')).toContainText('cancelled');
   } finally {
    release();
   }
  });
 }

 async function deliverHeldDetail(page: Page, release: () => void) {
  const received = page.waitForEvent('requestfinished', request =>
   new URL(request.url()).pathname === detailPath && request.method() === 'GET');
  release();
  await received;
  await page.evaluate(() => new Promise<void>(resolve =>
   requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
 }

 test('日志刷新返回先前状态后仍显示已取消任务', async ({ page }) => {
  const { result, release } = await openQueuedJob(page, detailPath);
  const status = result.getByRole('status');
  try {
   await cancelLogQuery(page, currentID);
   try {
    await expect(status).toContainText('cancelled', { timeout: heldReadObservationTimeout });
   } finally {
    await deliverHeldDetail(page, release);
   }
   expect(await status.textContent()).toContain('cancelled');
  } finally {
   release();
  }
 });

 test('取消回执未返回时不能改选任务', async ({ page }) => {
  const { result, held, release } = await openQueuedJob(page, cancelPath);
  try {
   await result.getByRole('button', { name: '取消任务' }).click();
   await held;
   await expect(page.getByRole('button', { name: chosenID, exact: true })).toBeDisabled();
   release();
   await expect(result.getByRole('status')).toContainText('cancelled');
   await expect(page.getByRole('button', { name: chosenID, exact: true })).toBeEnabled();
  } finally {
   release();
  }
 });

 test('日志刷新返回先前任务后仍显示所选任务', async ({ page }) => {
  const { result, release } = await openQueuedJob(page, detailPath);
  const id = result.locator('p.mono');
  try {
   await page.getByRole('button', { name: chosenID, exact: true }).click();
   try {
    await expect(id).toHaveText(chosenID, { timeout: heldReadObservationTimeout });
   } finally {
    await deliverHeldDetail(page, release);
   }
   expect(await id.textContent()).toBe(chosenID);
  } finally {
   release();
  }
 });
});
