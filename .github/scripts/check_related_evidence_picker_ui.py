"""Browser regression for choosing a source solve excerpt without copying its text."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "ctf_agent/web/app.js").read_text(encoding="utf-8")
IMPLEMENTATION = SOURCE[
    SOURCE.index("function editRelatedEvidence(") : SOURCE.index("async function loadRelatedChallenges(")
]


def browser_path() -> str | None:
    for name in ("google-chrome", "chromium", "chromium-browser", "chrome", "msedge"):
        if found := shutil.which(name):
            return found
    for candidate in (
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ):
        if candidate.exists():
            return str(candidate)
    return None


def main() -> int:
    browser = browser_path()
    if not browser:
        print("SKIP: Chrome/Chromium is not installed")
        return 0
    fixture = """<!doctype html><html><head><meta charset="utf-8"></head><body>
<dialog id="modal"></dialog><pre id="result">PENDING</pre><script>
const esc=value=>String(value??'').replace(/&/g,'&amp;').replace(/</g,'&lt;')
  .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const tr=value=>esc(value);
const i18n={locale:'ko',t:value=>value,format:(value,data)=>value.replace('{n}',data.n)};
const modal=document.querySelector('#modal');
let modalRendering=0;
const targetId='a'.repeat(32),sourceId='b'.repeat(32),jobId='c'.repeat(32),hash='d'.repeat(64);
const currentChallenge={id:targetId,workspace_id:'w'.repeat(32),related_challenges:[
  {id:sourceId,name:'Earlier challenge',status:'solved',evidence_observation:'',evidence_can_share_flag:false}
]};
const calls=[];
function path(id,workspaceId){return '/api/workspaces/'+workspaceId+'/challenges/'+id;}
function formSnapshot(form){return JSON.stringify([...new FormData(form)]);}
function openModal(title,subtitle,body,footer,formId){
  modalRendering++;
  modal.innerHTML='<form id="'+formId+'">'+body+'<footer>'+footer+'</footer></form>';
  modal.querySelector('form').dataset.initial=formSnapshot(modal.querySelector('form'));
  modal.showModal();
}
let releaseSlow=null;
async function api(url){
  calls.push(url);
  if(url.endsWith('/source-jobs')) return {jobs:[{id:jobId,status:'completed',created_at:'2026-12-12T00:00:00Z',has_notes:true}]};
  if(url.includes('?query=slow')) await new Promise(resolve=>{releaseSlow=resolve;});
  const text=url.includes('?query=fast') ? 'fast result' : 'AUTH ticket=example <img src=x onerror="window.hacked=true">';
  return {source_job_id:jobId,excerpts:[{sha256:hash,text}]};
}
""" + IMPLEMENTATION + """
(async()=>{
  const assert=(condition,message)=>{if(!condition)throw Error(message);};
  const wait=async test=>{for(let i=0;i<100;i++){if(test())return;await new Promise(r=>setTimeout(r,5));}throw Error('Timed out');};
  editRelatedEvidence(sourceId);
  const form=modal.querySelector('form');
  await wait(()=>!form.querySelector('select[name="source_job_id"]').disabled);
  const select=form.querySelector('select[name="source_job_id"]');
  assert(select.options.length===2&&select.value==='', 'source was selected without approval');
  select.value=jobId;
  select.dispatchEvent(new Event('change',{bubbles:true}));
  await wait(()=>form.querySelector('input[name="excerpt_sha256"]'));
  assert(form.textContent.includes('AUTH ticket=example'), 'source excerpt not shown');
  assert(!window.hacked && !form.querySelector('img'), 'excerpt rendered as HTML');
  form.querySelector('input[name="excerpt_sha256"]').click();
  assert(form.querySelector('textarea[name="observation"]').maxLength<1200, 'selected excerpt did not limit note length');
  form.querySelector('textarea[name="observation"]').value='Verified companion note';
  const chosen=Object.fromEntries(new FormData(form));
  assert(chosen.source_job_id===jobId&&chosen.excerpt_sha256===hash, 'source selection not submitted');
  assert(chosen.observation==='Verified companion note', 'manual observation was lost');
  assert(!Object.values(chosen).some(value=>String(value).includes('AUTH ticket=')), 'secret copied into form fields');
  const search=form.querySelector('#related-evidence-query');
  search.value='slow';form.querySelector('[data-action="search-related-evidence"]').click();
  await wait(()=>Boolean(releaseSlow));
  search.value='fast';form.querySelector('[data-action="search-related-evidence"]').click();
  await wait(()=>form.textContent.includes('fast result'));
  releaseSlow();await new Promise(r=>setTimeout(r,10));
  assert(form.textContent.includes('fast result')&&!form.textContent.includes('AUTH ticket=example'), 'stale search replaced current excerpt');
  assert(calls.some(url=>url.includes('?query=fast')), 'search query was not sent');
  form.querySelector('input[name="excerpt_sha256"]').checked=true;
  search.value='unsent edit';
  assert(new FormData(form).get('excerpt_query')==='fast', 'PUT query must match the displayed excerpt, not unsubmitted search text');
  modal.close();
  const source=currentChallenge.related_challenges[0];
  Object.assign(source,{evidence_source_job_id:jobId,evidence_excerpt_sha256:hash,
    evidence_excerpt_text:'Earlier shared excerpt',evidence_manual_observation:'Earlier manual note',
    evidence_observation:'[source_job:'+jobId+' sha256:'+hash+']\\nEarlier shared excerpt\\nEarlier manual note',
    evidence_active:true});
  editRelatedEvidence(sourceId);
  const again=modal.querySelector('form');
  assert(again.querySelector('textarea[name="observation"]').value==='Earlier manual note', 'editing duplicated the earlier excerpt');
  assert(again.dataset.canReuseExcerpt==='true'&&again.textContent.includes('Earlier shared excerpt'), 'existing excerpt not shown for safe reuse');
  document.querySelector('#result').textContent='PASS';
})().catch(error=>{document.querySelector('#result').textContent='FAIL '+error.message;});
</script></body></html>"""
    with tempfile.TemporaryDirectory(prefix="ctf-agent-related-ui-", ignore_cleanup_errors=True) as temp:
        root = Path(temp)
        page = root / "index.html"
        page.write_text(fixture, encoding="utf-8")
        command = [browser, "--headless=new", "--disable-gpu", "--no-first-run",
                   "--disable-extensions", "--disable-dev-shm-usage", "--virtual-time-budget=3000", "--dump-dom"]
        if sys.platform != "win32":
            command.append("--no-sandbox")
        result = subprocess.run(
            [*command, f"--user-data-dir={root / 'profile'}", page.as_uri()],
            capture_output=True, text=True, timeout=45, encoding="utf-8", errors="replace",
        )
        if result.returncode != 0 or '<pre id="result">PASS</pre>' not in result.stdout:
            print(result.stdout[-3000:])
            print(result.stderr[-1000:])
            return 1
    print("PASS: related evidence excerpt picker")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
