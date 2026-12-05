const findings = [
  {id:'WG-012', severity:'Critical', title:'Untrusted pull request input reaches shell', workflow:'pull-request.yml', location:'line 42', evidence:'run: echo "${{ github.event.pull_request.title }}"', description:'A pull request title is attacker-controlled input. Interpolating it directly into a shell command can allow command injection.', remediation:'Pass the value through an environment variable and quote it, or use a GitHub Action that handles the value as data.', confidence:'High'},
  {id:'WG-004', severity:'High', title:'Workflow token has write-all permissions', workflow:'release.yml', location:'line 4', evidence:'permissions: write-all', description:'This workflow grants the built-in token broad write permissions. A compromised action or unsafe input could modify repository resources.', remediation:'Set permissions to read-all at workflow level, then grant only the specific permission needed by each job.', confidence:'High'},
  {id:'WG-021', severity:'High', title:'Third-party action is not pinned to a commit', workflow:'release.yml', location:'line 29', evidence:'uses: acme/upload-release@v3', description:'Tags can move after review. This reference could execute different code in a future workflow run.', remediation:'Pin the action to a full-length commit SHA and document the source version in a comment.', confidence:'High'},
  {id:'WG-021', severity:'Medium', title:'Third-party action is not pinned to a commit', workflow:'ci.yml', location:'line 18', evidence:'uses: actions/setup-node@v4', description:'A moving version tag makes the workflow dependent on future changes outside your review process.', remediation:'Pin the action to a full-length commit SHA and review Dependabot updates deliberately.', confidence:'High'},
  {id:'WG-008', severity:'Medium', title:'pull_request_target can access write credentials', workflow:'deploy.yml', location:'line 6', evidence:'on: pull_request_target', description:'This trigger runs in the base repository context and requires special care with untrusted pull request content.', remediation:'Use pull_request for untrusted contributions, or avoid checking out and executing pull request code in this workflow.', confidence:'Medium'},
  {id:'WG-015', severity:'Medium', title:'Job permissions not explicitly declared', workflow:'ci.yml', location:'line 12', evidence:'jobs: test:', description:'Without explicit job permissions, the effective token scope is harder to audit and may change with repository defaults.', remediation:'Declare the minimum required permissions at workflow or job level.', confidence:'Medium'}
];
let workflows = [
  {name:'release.yml', triggers:'push · workflow_dispatch', findings:2, status:'Needs review'},
  {name:'pull-request.yml', triggers:'pull_request', findings:1, status:'Needs review'},
  {name:'ci.yml', triggers:'push · pull_request', findings:2, status:'Needs review'},
  {name:'deploy.yml', triggers:'pull_request_target', findings:1, status:'Needs review'}
];
const cloneFindings = list => list.map(f=>({...f}));
const cloneWorkflows = list => list.map(workflow=>({...workflow}));
const defaultReports = [
  {date:'Today, 10:18 AM', revision:'1a2c9f8', findings:6, status:'Completed', reportFindings:cloneFindings(findings)},
  {date:'Nov 12, 4:32 PM', revision:'6f912ce', findings:5, status:'Completed', reportFindings:cloneFindings(findings.slice(1))},
  {date:'Nov 08, 9:06 AM', revision:'0e3b44f', findings:5, status:'Completed', reportFindings:cloneFindings(findings.slice(0,5))}
].map(report => ({...report, repository: 'octo-labs/payment-service', sample: true}));

let selected = 0;
let scanning = false;
let history = (JSON.parse(localStorage.getItem('wg-history') || 'null') || defaultReports).map(report=>({...report,reportFindings:report.reportFindings||cloneFindings(findings),reportWorkflows:report.reportWorkflows||cloneWorkflows(workflows)}));
let retention = Number(localStorage.getItem('wg-retention') || 20);
let activeReport = history[0] ?? null;
let activeReportFindings = cloneFindings(activeReport?.reportFindings || []);
workflows = cloneWorkflows(activeReport?.reportWorkflows || workflows);
let cacheEnabled = localStorage.getItem('wg-cache-enabled') !== 'false';
let serviceWorkerRegistration = null;
let updateReloadRequested = false;
const $ = selector => document.querySelector(selector);
const escapeHtml = value => String(value).replace(/[&<>'"]/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#039;','"':'&quot;'}[char]));
const sevClass = severity => severity.toLowerCase();
const severityTotals = list => ['Critical','High','Medium'].reduce((summary,severity)=>{summary[severity]=list.filter(finding=>finding.severity===severity).length;return summary;},{});

function setTheme(theme){
  const isDark=theme==='dark'; document.documentElement.dataset.theme=theme; localStorage.setItem('wg-theme',theme);
  const button=$('#themeToggle'), settingsButton=$('#settingsTheme');
  button.textContent=isDark?'☼':'◐'; button.title=isDark?'Switch to light theme':'Switch to dark theme'; button.setAttribute('aria-label',button.title); button.setAttribute('aria-pressed',String(isDark));
  settingsButton.textContent=isDark?'Dark':'Light'; settingsButton.setAttribute('aria-pressed',String(isDark));
}
function findingRowMarkup(finding,index){return `<button type="button" class="finding-row ${index===selected?'active':''}" data-select="${index}" aria-label="View ${escapeHtml(finding.severity.toLowerCase())} finding: ${escapeHtml(finding.title)}"><i class="finding-bar ${sevClass(finding.severity)}"></i><span class="finding-main"><span class="finding-title">${escapeHtml(finding.title)}</span><span class="finding-meta">${escapeHtml(finding.id)} · ${escapeHtml(finding.workflow)} · ${escapeHtml(finding.location)}</span></span><span class="badge ${sevClass(finding.severity)}">${escapeHtml(finding.severity)}</span></button>`;}
function renderPriority(){$('#priorityList').innerHTML=activeReportFindings.slice(0,3).map((finding,index)=>findingRowMarkup(finding,index)).join('');}
function renderSummary(){const totals=severityTotals(activeReportFindings),workflowCount=workflows.length,descriptions={Critical:count=>count?'Requires prompt attention':'No critical findings',High:count=>count?'Review before next release':'No high findings',Medium:count=>count?'Improve when practical':'No medium findings'};['Critical','High','Medium'].forEach(severity=>{$(`#metric${severity}Count`).textContent=totals[severity];$(`#metric${severity}Description`).textContent=descriptions[severity](totals[severity]);});$('#metricWorkflowCount').textContent=workflowCount;$('#metricWorkflowTotal').textContent=`/ ${workflowCount}`;$('#metricWorkflowDescription').textContent=workflowCount?'Complete coverage':'No workflows found';}
function renderPosture(){const totals=severityTotals(activeReportFindings),weights={Critical:35,High:15,Medium:5},score=Math.max(0,100-Object.entries(totals).reduce((deduction,[severity,count])=>deduction+count*weights[severity],0)),noun=count=>`${count} finding${count===1?'':'s'}`;$('#postureScore').textContent=score;$('#postureScoreRing').setAttribute('aria-valuenow',String(score));$('#postureScoreRing').setAttribute('aria-valuetext',`${score} out of 100`);$('#postureScoreRing').style.setProperty('--posture-score',`${score}%`);['Critical','High','Medium'].forEach(severity=>{$(`#posture${severity}Count`).textContent=noun(totals[severity]);$(`#posture${severity}Bar`).style.width=`${Math.min(100,totals[severity]*weights[severity])}%`;});}
function filtered(){const severity=$('#severityFilter')?.value||'all',workflow=$('#workflowFilter')?.value||'all',query=($('#findSearch')?.value||'').toLowerCase();return activeReportFindings.map((finding,index)=>({...finding,index})).filter(finding=>(severity==='all'||finding.severity===severity)&&(workflow==='all'||finding.workflow===workflow)&&(!query||`${finding.title} ${finding.id} ${finding.workflow}`.toLowerCase().includes(query)));}
function detailMarkup(finding){if(!finding)return '<p class="muted">Select a finding to inspect evidence and remediation guidance.</p>';return `<div class="detail-top"><span class="badge ${sevClass(finding.severity)}">${escapeHtml(finding.severity)}</span><span class="finding-meta">${escapeHtml(finding.id)}</span></div><h2>${escapeHtml(finding.title)}</h2><p>${escapeHtml(finding.description)}</p><div class="detail-section"><h3>Evidence</h3><div class="evidence">${escapeHtml(finding.workflow)} · ${escapeHtml(finding.location)}<br>${escapeHtml(finding.evidence)}</div></div><div class="detail-section"><h3>Recommended remediation</h3><p class="remediation">${escapeHtml(finding.remediation)}</p></div><div class="detail-section"><h3>Detection confidence</h3><p>${escapeHtml(finding.confidence)} · Rule set 2026.11</p></div>`;}
function detail(finding){$('#detailCard').innerHTML=detailMarkup(finding);}
function renderFindings(){const results=filtered();$('#findingTotal').textContent=results.length;$('#findingList').innerHTML=results.length?results.map(finding=>findingRowMarkup(finding,finding.index)).join(''):'<div class="empty"><strong>No findings match these filters.</strong><p>Try changing the severity or workflow filter.</p></div>';detail(activeReportFindings[selected]);}
function renderWorkflows(){$('#workflowList').innerHTML=workflows.map(workflow=>`<div class="workflow-row"><div class="file-icon">⌘</div><div><strong>${escapeHtml(workflow.name)}</strong><span>${escapeHtml(workflow.triggers)}</span></div><div class="workflow-status"><span class="badge ${workflow.findings>1?'high':'medium'}">${workflow.findings} finding${workflow.findings>1?'s':''}</span><span>${escapeHtml(workflow.status)}</span></div></div>`).join('');}
function renderHistory(){if(!history.length){$('#historyList').innerHTML='<div class="empty-state"><span class="empty-icon">◷</span><strong>No reports saved</strong><p>Run a scan below to create a local report for this repository.</p></div>';return;}$('#historyList').innerHTML=history.map((report,index)=>`<div class="history-row ${index===0?'current-scan':''}" ${index===0?'id="currentScanReport" tabindex="-1"':''}><div class="file-icon">◷</div><div><strong>${escapeHtml(report.date)}${index===0?' · Latest scan':''}</strong><span>Revision ${escapeHtml(report.revision)} · Rule set 2026.11</span></div><div class="workflow-status"><span class="badge ${report.findings>6?'high':'medium'}">${report.findings} findings</span><span>${escapeHtml(report.status)}</span></div><button class="text-btn" type="button" data-view-report="${index}">View report →</button></div>`).join('');}
function toast(message){const toastEl=$('#toast');toastEl.textContent=message;toastEl.classList.add('show');setTimeout(()=>toastEl.classList.remove('show'),2600);}

function dialogFocusable(dialog){return [...dialog.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')].filter(element=>element.getClientRects().length);}
function openDialog(dialog,trigger,initialSelector){dialog._returnFocus=trigger||document.activeElement;dialog.classList.add('show');dialog.setAttribute('aria-hidden','false');requestAnimationFrame(()=>{(dialog.querySelector(initialSelector)||dialogFocusable(dialog)[0])?.focus();});}
function closeDialog(dialog){if(!dialog.classList.contains('show'))return;dialog.classList.remove('show');dialog.setAttribute('aria-hidden','true');dialog._returnFocus?.focus?.();}
function trapDialogFocus(event){if(event.key!=='Tab')return;const dialog=document.querySelector('.modal-backdrop.show, .finding-sheet-backdrop.show');if(!dialog)return;const focusable=dialogFocusable(dialog);if(!focusable.length){event.preventDefault();return;}const first=focusable[0],last=focusable.at(-1);if(event.shiftKey&&document.activeElement===first){event.preventDefault();last.focus();}else if(!event.shiftKey&&document.activeElement===last){event.preventDefault();first.focus();}}
function openFindingSheet(finding,trigger){if(!window.matchMedia('(max-width: 760px)').matches)return;$('#findingSheetContent').innerHTML=detailMarkup(finding);openDialog($('#findingSheet'),trigger,'#findingSheetClose');}
function closeFindingSheet(){closeDialog($('#findingSheet'));}
function show(view,{writeHash=true,scroll=true}={}){if(!document.getElementById(view))view='overview';document.querySelectorAll('.view').forEach(section=>section.classList.toggle('active',section.id===view));document.querySelectorAll('.nav-link[data-view]').forEach(link=>link.classList.toggle('active',link.dataset.view===view));if(writeHash&&location.hash!==`#${view}`)location.hash=view;if(scroll)window.scrollTo({top:0,behavior:'smooth'});}
function openReport(report){
  activeReport = report ?? null;
  activeReportFindings = cloneFindings(report?.reportFindings || []);
  workflows = cloneWorkflows(report?.reportWorkflows || []);
  selected = 0;
  $('#reportRepository').textContent = report?.repository || 'Repository unavailable';
  $('#exportBtn').disabled = !activeReport;
  $('#severityFilter').value = 'all';
  $('#workflowFilter').value = 'all';
  $('#findSearch').value = '';
  renderSummary();
  renderPosture();
  renderPriority();
  renderFindings();
  renderWorkflows();
}
function download(format){
  if (!activeReport) return;
  const report = {
    repository: activeReport.repository ?? null,
    scanned_at: activeReport.scanned_at ?? null,
    revision: activeReport.revision ?? null,
    rule_set: '2026.11',
    sample: activeReport.sample === true,
    findings: activeReportFindings
  };
  const body = format === 'json' ? JSON.stringify(report, null, 2) : `# Branchlock ${report.sample ? 'sample report' : 'report'}\n\n**Repository:** ${report.repository ?? 'Unavailable'}\n\n**Revision:** ${report.revision ?? 'Unavailable'}\n\n**Scanned at:** ${report.scanned_at ?? 'Unavailable'}\n\n## Findings\n\n${report.findings.map(finding=>`### [${finding.severity}] ${finding.title}\n\n- **Rule:** ${finding.id}\n- **Location:** ${finding.workflow}:${finding.location}\n- **Remediation:** ${finding.remediation}\n`).join('\n')}`;
  const blob = new Blob([body], {type:format === 'json' ? 'application/json' : 'text/markdown'});
  const anchor = document.createElement('a');
  anchor.href = URL.createObjectURL(blob);
  anchor.download = `workflow-guardian-report.${format === 'json' ? 'json' : 'md'}`;
  anchor.click();
  URL.revokeObjectURL(anchor.href);
  closeDialog($('#modal'));
  toast(`${format.toUpperCase()} report downloaded`);
}
function setScanState(running){document.querySelectorAll('#scanBtn,#historyScan').forEach(button=>{button.disabled=running;button.innerHTML=running?'◌ Scanning':'↻ Scan';});$('#scanNotice').classList.toggle('scanning',running);if(running)$('#scanStatusText').innerHTML='<strong>Scan in progress</strong> Reading public workflow files without credentials';}
function applyReport(report){
  const saved = {
    repository: report.repository,
    scanned_at: report.scanned_at,
    date: new Date(report.scanned_at).toLocaleString([], {month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}),
    revision: report.revision,
    findings: report.findings.length,
    status: 'Completed',
    reportFindings: report.findings,
    reportWorkflows: report.workflows
  };
  history.unshift(saved);
  history = history.slice(0, retention);
  localStorage.setItem('wg-history', JSON.stringify(history));
  $('#repoInput').value = report.repository;
  openReport(saved);
  renderHistory();
  $('#scanStatusText').innerHTML = `<strong>Last scan completed</strong> at revision <code>${escapeHtml(report.revision.slice(0,7))}</code> · public repository, no credentials used`;
}
async function github(path){const response=await fetch(`https://api.github.com${path}`,{credentials:'omit',headers:{'Accept':'application/vnd.github+json'}});const payload=await response.json();if(!response.ok)throw new Error(response.status===403||response.status===404?'Only accessible public repositories can be scanned without credentials.':payload.message||'GitHub could not complete the scan.');return payload;}
async function gitlab(path){const response=await fetch(`https://gitlab.com/api/v4${path}`,{credentials:'omit'});const payload=await response.json();if(!response.ok)throw new Error(response.status===401||response.status===403||response.status===404?'Only accessible public GitLab.com projects can be scanned without credentials.':payload.message||'GitLab could not complete the scan.');return payload;}
function scanText(workflow,content){const output=[];content.split(/\r?\n/).forEach((raw,index)=>{const line=raw.trim(),number=index+1;if(/^permissions:\s*write-all\s*(?:#.*)?$/.test(line))output.push({id:'WG-004',severity:'High',title:'Workflow token has write-all permissions',workflow,location:`line ${number}`,evidence:raw,description:'This workflow grants the built-in token broad write permissions.',remediation:'Set permissions to read-all, then grant only the permissions each job requires.',confidence:'High'});if(/^on:\s*pull_request_target\s*(?:#.*)?$/.test(line)||/^pull_request_target:\s*$/.test(line))output.push({id:'WG-008',severity:'Medium',title:'pull_request_target can access write credentials',workflow,location:`line ${number}`,evidence:raw,description:'This trigger runs in the base repository context and requires special care with untrusted pull request content.',remediation:'Use pull_request for untrusted contributions, or do not execute pull-request code.',confidence:'Medium'});const action=line.match(/\buses:\s*([^\s#]+)/);if(action&&!/@[0-9a-f]{40}$/i.test(action[1]))output.push({id:'WG-021',severity:'Medium',title:'Third-party action is not pinned to a commit',workflow,location:`line ${number}`,evidence:raw,description:'A movable action reference can execute code that was not reviewed with this workflow.',remediation:'Pin the action to a full-length commit SHA.',confidence:'High'});if(/^run:\s*.*\$\{\{\s*github\.event\.pull_request\.(title|body)/.test(line))output.push({id:'WG-012',severity:'Critical',title:'Untrusted pull request input reaches shell',workflow,location:`line ${number}`,evidence:raw,description:'Pull-request title or body data is attacker-controlled.',remediation:'Pass the value through an environment variable and quote it.',confidence:'High'});});return output;}
function scanGitLabText(content){const output=[];content.split(/\r?\n/).forEach((raw,index)=>{const line=raw.trim(),number=index+1,add=(id,severity,title,description,remediation)=>output.push({id,severity,title,workflow:'.gitlab-ci.yml',location:`line ${number}`,evidence:raw,description,remediation,confidence:'Medium'});if(/^\s*include:\s*remote:/.test(raw)||/^\s*remote:/.test(raw))add('GL-001','High','Remote CI include requires trust review','Remote included configuration can change outside this project review.','Prefer a reviewed local include or pin a trusted immutable source.');if(/\bCI_JOB_TOKEN\b.*(?:curl|wget)|(?:curl|wget).*\bCI_JOB_TOKEN\b/.test(line))add('GL-002','High','CI job token may reach an external command','Passing CI_JOB_TOKEN to an external command can disclose project access.','Avoid passing job tokens to third parties; use narrowly scoped, trusted endpoints.');if(/(?:curl|wget)\b.*\|\s*(?:ba)?sh\b/.test(line))add('GL-003','High','Downloaded content is executed by a shell','A network response is executed without a reviewed, immutable artifact.','Download a pinned artifact, verify its digest, then execute it.');const image=line.match(/^image:\s*([^\s#]+)/);if(image&&/:latest$/.test(image[1]))add('GL-004','Medium','Container image uses a mutable latest tag','Mutable image tags can change between pipeline runs.','Pin the image to a reviewed version or digest.');});return output;}
function repositoryFor(provider,raw){const wrongHost=provider==='gitlab'?'github.com/':'gitlab.com/',normalized=raw.replace(/^https?:\/\//,'').toLowerCase(),pattern=provider==='gitlab'?/^(?:https?:\/\/)?(?:gitlab\.com\/)?([\w.-]+(?:\/[\w.-]+)+)\/?$/:/^(?:https?:\/\/)?(?:github\.com\/)?([\w.-]+)\/([\w.-]+)\/?$/;if(normalized.startsWith(wrongHost))return null;const match=raw.match(pattern);if(!match)return null;return provider==='gitlab'?match[1]:`${match[1]}/${match[2]}`;}
function updateProviderControl(){const provider=$('#providerSelect').value,isGitLab=provider==='gitlab',input=$('#repoInput'),name=isGitLab?'GitLab':'GitHub';input.setAttribute('aria-label',`Public ${name} repository`);input.placeholder=isGitLab?'group/project or GitLab URL':'owner/repository or GitHub URL';localStorage.setItem('wg-provider',provider);}
const MAX_WORKFLOWS = 40;
const MAX_WORKFLOW_BYTES = 256 * 1024;
const MAX_SCAN_BYTES = 4 * 1024 * 1024;
const MAX_REPORT_FINDINGS = 500;
async function startGitHub(repository){
  const meta = await github(`/repos/${repository}`);
  if (meta.private) throw new Error('Private repositories are not supported.');
  const head = await github(`/repos/${repository}/commits/${encodeURIComponent(meta.default_branch)}`);
  const tree = await github(`/repos/${repository}/git/trees/${head.commit.tree.sha}?recursive=1`);
  if (tree.truncated) throw new Error('GitHub returned an incomplete file list. Scan cancelled.');
  const files = tree.tree.filter(item => item.type === 'blob' && /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(item.path));
  if (!files.length) throw new Error('No GitHub Actions workflow files were found.');
  if (files.length > MAX_WORKFLOWS) throw new Error(`This scanner supports up to ${MAX_WORKFLOWS} workflow files.`);
  if (files.some(file => file.size > MAX_WORKFLOW_BYTES)) throw new Error('A workflow exceeds the 256 KiB file limit.');
  let decodedBytes = 0;
  const reportFindings = [], reportWorkflows = [];
  for (const file of files) {
    const blob = await github(`/repos/${repository}/git/blobs/${file.sha}`);
    const encoded = blob.content.replace(/\s/g, '');
    if (encoded.length > 4 * Math.ceil(MAX_WORKFLOW_BYTES / 3)) throw new Error('A workflow exceeds the 256 KiB file limit.');
    const raw = atob(encoded);
    if (raw.length > MAX_WORKFLOW_BYTES) throw new Error('A workflow exceeds the 256 KiB file limit.');
    decodedBytes += raw.length;
    if (decodedBytes > MAX_SCAN_BYTES) throw new Error('Workflows exceed the 4 MiB scan limit.');
    const content = new TextDecoder().decode(Uint8Array.from(raw, char => char.charCodeAt(0)));
    const name = file.path.split('/').pop();
    const items = scanText(name, content);
    if (reportFindings.length + items.length > MAX_REPORT_FINDINGS) throw new Error('This scan returned more than 500 findings.');
    reportFindings.push(...items);
    reportWorkflows.push({name,triggers:'Scanned workflow',findings:items.length,status:items.length?'Needs review':'No findings'});
  }
  applyReport({repository,revision:head.sha,scanned_at:new Date().toISOString(),findings:reportFindings,workflows:reportWorkflows});
  toast(`Scan complete — ${reportFindings.length} findings detected`);
}
async function startGitLab(project){
  const id = encodeURIComponent(project);
  const meta = await gitlab(`/projects/${id}`);
  const head = await gitlab(`/projects/${id}/repository/commits/${encodeURIComponent(meta.default_branch)}`);
  const response = await fetch(`https://gitlab.com/api/v4/projects/${id}/repository/files/${encodeURIComponent('.gitlab-ci.yml')}/raw?ref=${encodeURIComponent(head.id)}`,{credentials:'omit'});
  if (!response.ok) throw new Error('No .gitlab-ci.yml was found in this public project.');
  const findings = scanGitLabText(await response.text());
  applyReport({repository:`gitlab.com/${project}`,revision:head.id,scanned_at:new Date().toISOString(),findings,workflows:[{name:'.gitlab-ci.yml',triggers:'Scanned GitLab CI',findings:findings.length,status:findings.length?'Needs review':'No findings'}]});
}
async function startScan(){if(scanning||!navigator.onLine)return;const provider=$('#providerSelect').value,repository=repositoryFor(provider,$('#repoInput').value.trim()),name=provider==='gitlab'?'GitLab':'GitHub';if(!repository){toast(`Enter a public ${name} repository or URL`);return;}scanning=true;setScanState(true);try{if(provider==='gitlab'){await startGitLab(repository);toast('GitLab CI scan complete');}else await startGitHub(repository);}catch(error){toast(error.message||`${name} scan failed.`);}finally{scanning=false;setScanState(false);}}
function showUpdateAvailable(){const prompt=$('#updatePrompt');prompt.hidden=false;$('#updateDescription').textContent='A newer version is ready. Restart when you are ready to use it.';}
function hideUpdateAvailable(){$('#updatePrompt').hidden=true;}
function watchServiceWorker(registration){serviceWorkerRegistration=registration;if(registration.waiting&&navigator.serviceWorker.controller)showUpdateAvailable();if(registration._branchlockUpdatesWatched)return;registration._branchlockUpdatesWatched=true;registration.addEventListener('updatefound',()=>{const worker=registration.installing;if(!worker)return;worker.addEventListener('statechange',()=>{if(worker.state==='installed'&&navigator.serviceWorker.controller)showUpdateAvailable();});});}
function registerServiceWorker(){return navigator.serviceWorker.register('./sw.js').then(registration=>{watchServiceWorker(registration);return registration;});}
async function checkForUpdates(){if(!('serviceWorker' in navigator)||!cacheEnabled){toast('Enable offline application shell to check for updates.');return;}try{const registration=serviceWorkerRegistration||await registerServiceWorker();await registration.update();if(registration.waiting&&navigator.serviceWorker.controller){showUpdateAvailable();toast('A newer version is ready to install.');}else if(!registration.installing)toast('Branchlock is up to date.');}catch{toast('Could not check for updates.');}}
function applyAvailableUpdate(){const worker=serviceWorkerRegistration?.waiting;if(!worker){checkForUpdates();return;}updateReloadRequested=true;worker.postMessage({type:'SKIP_WAITING'});}
function updateCacheControl(){const button=$('#cacheToggle'),description=$('#cacheDescription'),updateButton=$('#checkUpdate');button.classList.toggle('on',cacheEnabled);button.setAttribute('aria-pressed',String(cacheEnabled));description.textContent=cacheEnabled?'Cache the application shell so saved reports remain readable offline.':'Offline shell caching is disabled. Saved reports remain in this browser.';updateButton.disabled=!cacheEnabled;updateButton.title=cacheEnabled?'Check for a newer app version':'Enable offline application shell to check for updates.';if(!cacheEnabled){hideUpdateAvailable();$('#updateDescription').textContent='Enable offline application shell to check for new versions.';}else if($('#updatePrompt').hidden)$('#updateDescription').textContent='Check for a newer version. When one is ready, you can restart into it.';}
async function setOfflineCache(enabled) {
  cacheEnabled = enabled;
  localStorage.setItem('wg-cache-enabled', String(enabled));
  updateCacheControl();
  if (!('serviceWorker' in navigator)) {
    toast('Offline caching is not supported in this browser.');
    return;
  }
  try {
    if (enabled) {
      await registerServiceWorker();
      toast('Offline shell caching enabled');
      return;
    }
    const scope = new URL('./', location.href).href;
    const registration = await navigator.serviceWorker.getRegistration(scope);
    if (registration?.scope === scope) await registration.unregister();
    serviceWorkerRegistration = null;
    if ('caches' in window) {
      const prefix = 'branchlock:' + scope + ':';
      const keys = await caches.keys();
      await Promise.all(keys.filter(key => key.startsWith(prefix) || /^branchlock-v\d+$/.test(key))
        .map(key => caches.delete(key)));
    }
    toast('Offline shell caching disabled');
  } catch {
    toast(enabled ? 'Offline caching could not be enabled' : 'Offline cache cleanup could not be completed');
  }
}
function updateNetworkStatus(){const online=navigator.onLine;$('#networkStatus').textContent=online?'Online':'Offline';$('#networkStatus').setAttribute('aria-label',online?'Network status: online':'Network status: offline');}
function initializeScanner(){const isGitLab=$('#providerSelect').value==='gitlab';$('#scanStatusText').innerHTML=`<strong>Ready to scan</strong> public ${isGitLab?'GitLab CI':'GitHub Actions'} workflows directly from this browser. No credentials are requested or retained.`;}

document.addEventListener('click',event=>{const nav=event.target.closest('[data-view]');if(nav){event.preventDefault();show(nav.dataset.view);}const go=event.target.closest('[data-go]');if(go)show(go.dataset.go);const finding=event.target.closest('[data-select]');if(finding){selected=Number(finding.dataset.select);renderPriority();renderFindings();openFindingSheet(activeReportFindings[selected],finding);}const reportButton=event.target.closest('[data-view-report]');if(reportButton){const report=history[Number(reportButton.dataset.viewReport)];openReport(report);show('findings');toast(`Showing report from ${report.date}`);}});
$('#scanBtn').addEventListener('click',startScan);$('#historyScan').addEventListener('click',startScan);$('#scanDetails').addEventListener('click',()=>{openReport(history[0]);show('findings');toast('Showing findings from the latest scan');});
['severityFilter','workflowFilter','findSearch'].forEach(id=>$('#'+id).addEventListener(id==='findSearch'?'input':'change',renderFindings));
$('#filterClear').addEventListener('click',()=>{$('#severityFilter').value='all';$('#workflowFilter').value='all';$('#findSearch').value='';renderFindings();});
$('#retention').value=String(retention);$('#retention').addEventListener('change',event=>{retention=Number(event.target.value);history=history.slice(0,retention);localStorage.setItem('wg-retention',String(retention));localStorage.setItem('wg-history',JSON.stringify(history));renderHistory();toast(`Keeping the newest ${retention} reports per repository`);});
$('#exportBtn').addEventListener('click',event=>openDialog($('#modal'),event.currentTarget,'#jsonExport'));$('#mdExport').addEventListener('click',()=>download('md'));$('#jsonExport').addEventListener('click',()=>download('json'));$('#modalClose').addEventListener('click',()=>closeDialog($('#modal')));$('#modal').addEventListener('click',event=>{if(event.target===$('#modal'))closeDialog($('#modal'));});
$('#findingSheetClose').addEventListener('click',closeFindingSheet);$('#findingSheet').addEventListener('click',event=>{if(event.target===$('#findingSheet'))closeFindingSheet();});
function clearReports(message){history=[];localStorage.setItem('wg-history','[]');openReport(null);renderHistory();toast(message);}
$('#clearReports').addEventListener('click',()=>{if(confirm('Clear all saved reports for this repository? This cannot be undone.'))clearReports('Reports cleared locally');});$('#clearData').addEventListener('click',()=>{if(confirm('Clear all local analysis data? This cannot be undone.'))clearReports('Local analysis data cleared');});
$('#cacheToggle').addEventListener('click',()=>setOfflineCache(!cacheEnabled));$('#checkUpdate').addEventListener('click',checkForUpdates);$('#applyUpdate').addEventListener('click',applyAvailableUpdate);$('#providerSelect').value=localStorage.getItem('wg-provider')||'github';$('#providerSelect').addEventListener('change',()=>{updateProviderControl();initializeScanner();$('#repoInput').focus();});$('#helpBtn').addEventListener('click',()=>toast('Tip: findings are explainable and never modify your repository.'));$('#themeToggle').addEventListener('click',()=>setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark'));$('#settingsTheme').addEventListener('click',()=>setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark'));
document.addEventListener('keydown',event=>{if((event.metaKey||event.ctrlKey)&&event.key.toLowerCase()==='k'){event.preventDefault();$('#repoInput').focus();}if(event.key==='Escape'){closeDialog($('#modal'));closeFindingSheet();}trapDialogFocus(event);});
window.addEventListener('hashchange',()=>show(location.hash.slice(1)||'overview',{writeHash:false,scroll:false}));window.addEventListener('online',updateNetworkStatus);window.addEventListener('offline',updateNetworkStatus);
setTheme(localStorage.getItem('wg-theme')||'dark');updateProviderControl();updateCacheControl();updateNetworkStatus();openReport(activeReport);renderHistory();show(location.hash.slice(1)||'overview',{writeHash:false,scroll:false});initializeScanner();
if('serviceWorker' in navigator&&cacheEnabled){navigator.serviceWorker.addEventListener('controllerchange',()=>{if(updateReloadRequested)window.location.reload();});window.addEventListener('load',()=>registerServiceWorker().catch(()=>{}));}
