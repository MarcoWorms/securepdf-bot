import {sha256} from './vendor/sha2.js';
const $ = selector => document.querySelector(selector);
const show = (selector, visible = true) => { $(selector).hidden = !visible; };
const icons = () => window.lucide?.createIcons();
const sizeLabel = n => n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
const id = location.pathname.match(/^\/scan\/([a-f0-9]{32})$/)?.[1];
let maxBytes = 32 * 1024 * 1024, selectedFile, mode = 'file', report, ownerToken, toastTimer;
function notify(message) { $('#toast').textContent = message; show('#toast'); clearTimeout(toastTimer); toastTimer = setTimeout(() => show('#toast', false), 4000); }
async function api(url, options) {
  const response = await fetch(url, options);
  const body = await response.json();
  if (!response.ok) throw new Error(body.message || 'Something went wrong. Please try again.');
  return body;
}
async function copy(text) {
  if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text);
  else {
    const input = document.createElement('textarea'); input.value = text; document.body.append(input); input.select();
    const copied = document.execCommand('copy'); input.remove(); if (!copied) throw new Error('Copy unavailable. Select the address in your browser.');
  }
  notify('Link copied');
}
function storeToken(scanId, token) { try { localStorage.setItem(`pdf-owner-${scanId}`, token); } catch {} }
function getToken(scanId) { try { return localStorage.getItem(`pdf-owner-${scanId}`); } catch { return null; } }
function bindDrop(element, handler, linkHandler) {
  ['dragenter', 'dragover'].forEach(event => element.addEventListener(event, e => { e.preventDefault(); element.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(event => element.addEventListener(event, e => { e.preventDefault(); element.classList.remove('over'); }));
  element.addEventListener('drop', e => {
    if (e.dataTransfer.files[0]) handler(e.dataTransfer.files[0]);
    else if (linkHandler) {
      const url = (e.dataTransfer.getData('text/uri-list') || e.dataTransfer.getData('text/plain')).split('\n').find(v => /^https?:\/\//.test(v));
      if (url) linkHandler(url);
    }
  });
}
function selectFile(file) {
  $('#upload-error').textContent = '';
  if (file.size > maxBytes) { $('#upload-error').textContent = `Choose a PDF smaller than ${sizeLabel(maxBytes)}.`; return; }
  selectedFile = file; $('#chosen-name').textContent = file.name; $('#chosen-size').textContent = sizeLabel(file.size);
}
function tab(next) {
  mode = next;
  ['file', 'link'].forEach(name => { $(`#${name}-tab`).setAttribute('aria-selected', String(name === mode)); show(`#${name}-panel`, name === mode); });
  $('#upload-url').required = mode === 'link';
}
function sendUpload(body, json = false) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest(); xhr.open('POST', '/api/scans'); xhr.timeout = 100000;
    if (json) xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.upload.onprogress = e => { if (e.lengthComputable) $('#progress').value = Math.round(e.loaded / e.total * 100); };
    xhr.onload = () => {
      try { const data = JSON.parse(xhr.responseText); xhr.status < 300 ? resolve(data) : reject(new Error(data.message || 'Upload failed.')); }
      catch { reject(new Error('Upload failed. Please try again.')); }
    };
    xhr.onerror = xhr.ontimeout = () => reject(new Error('Connection interrupted. Please try again.'));
    xhr.send(body);
  });
}
async function upload(e) {
  e.preventDefault(); $('#upload-error').textContent = '';
  if (!$('#retain').checked) return;
  if (mode === 'file' && !selectedFile) { $('#upload-error').textContent = 'Choose a PDF first.'; return; }
  $('#scan-button').disabled = true; show('#upload-progress'); $('#progress').value = 0;
  $('#progress-label').textContent = mode === 'file' ? 'Uploading your PDF…' : 'Fetching the PDF…';
  try {
    let body;
    if (mode === 'file') { body = new FormData(); body.append('retain', 'true'); body.append('file', selectedFile); }
    else body = JSON.stringify({url: $('#upload-url').value.trim(), retain: true});
    const data = await sendUpload(body, mode === 'link'); storeToken(data.id, data.delete_token);
    location.href = `${data.url}#delete=${encodeURIComponent(data.delete_token)}`;
  } catch (error) { $('#upload-error').textContent = error.message; $('#scan-button').disabled = false; show('#upload-progress', false); }
}
function list(title, entries) {
  if (!entries?.length) return;
  const heading = document.createElement('h3'); heading.textContent = title;
  const ul = document.createElement('ul'); entries.forEach(entry => { const li = document.createElement('li'); li.textContent = String(entry); ul.append(li); });
  $('#findings').append(heading, ul);
}
const descriptions = {
  clean: 'No supported compromise signals were found in this file or its links.',
  unsafe: 'The scan found high-risk content. Do not open or distribute this PDF.',
  review: 'The scan found content or links worth reviewing before opening.',
  incomplete: 'Some checks could not finish. This result does not confirm the file is safe.',
};
async function loadReport() {
  try {
    const data = await api(`/api/scan/${id}`); report = data;
    $('#report-name').textContent = data.name;
    $('#report-size').textContent = sizeLabel(data.size);
    $('#report-hash').textContent = data.sha256;
    $('#scan-date').textContent = new Date(data.report?.scanned_at || data.created_at).toLocaleString();
    show('#owner-tools', Boolean(ownerToken) && !data.telegram);
    if (data.status === 'queued' || data.status === 'scanning') {
      $('#scan-title').textContent = data.status === 'queued' ? 'Your PDF is queued' : 'Scanning your PDF';
      $('#scan-description').textContent = 'You can keep this link. The result will appear here when ready.';
      setTimeout(loadReport, 2000); return;
    }
    if (data.status === 'failed') {
      $('#scan-title').textContent = 'Scan could not finish';
      $('#scan-description').textContent = 'The uploaded file was deleted. Try scanning again.';
      return;
    }
    const r = data.report;
    $('#scan-header').className = `scan-header ${r.level}`;
    $('#scan-title').textContent = r.title;
    $('#scan-description').textContent = descriptions[r.level];
    $('#status-icon').replaceChildren();
    const icon = document.createElement('i'); icon.dataset.lucide = {clean: 'shield-check', unsafe: 'shield-x', review: 'shield-alert', incomplete: 'circle-help'}[r.level]; $('#status-icon').append(icon); icons();
    $('#report-engine').textContent = r.engine;
    $('#findings').replaceChildren(); list('Findings', r.findings); list('Incomplete checks', r.coverage); list('Checks passed', r.passed); list('Linked domains', r.domains);
    show('#verify-section');
    if (data.preview_allowed) { show('#viewer'); await loadPdf(); }
    else { show('#preview-unavailable'); $('#preview-reason').textContent = data.telegram ? 'This PDF was scanned in Telegram and deleted after scanning. You can still verify a copy below.' : 'Preview is disabled because this file needs review or could not be fully checked.'; }
  } catch (error) {
    $('#scan-title').textContent = 'Report unavailable'; $('#scan-description').textContent = error.message;
    show('#owner-tools', false); $('#share-button').disabled = true;
  }
}
let pdf, pageNumber = 1, zoom = 1, renderTask, renderSequence = 0;
async function loadPdf() {
  try {
    const pdfjs = await import('./vendor/pdf.mjs');
    pdfjs.GlobalWorkerOptions.workerSrc = '/static/vendor/pdf.worker.mjs';
    pdf = await pdfjs.getDocument({url: `/api/scan/${id}/pdf`, enableXfa: false, isEvalSupported: false,
      standardFontDataUrl: '/static/vendor/standard_fonts/', cMapUrl: '/static/vendor/cmaps/',
      cMapPacked: true, wasmUrl: '/static/vendor/wasm/', maxImageSize: 16000000, canvasMaxAreaInBytes: 64000000}).promise;
    await renderPage();
  } catch { $('#viewer-message').textContent = 'Preview unavailable for this PDF. The scan result above is still available.'; show('#viewer-message'); }
}
async function renderPage() {
  if (!pdf) return;
  const seq = ++renderSequence;
  if (renderTask) { renderTask.cancel(); try { await renderTask.promise; } catch {} }
  const page = await pdf.getPage(pageNumber);
  if (seq !== renderSequence) return;
  const base = page.getViewport({scale: 1}), width = Math.max(200, $('#paper-area').clientWidth - (innerWidth <= 650 ? 24 : 56));
  const scale = Math.min(width / base.width, 1.35) * zoom;
  const ratio = Math.min(devicePixelRatio || 1, 2);
  const viewport = page.getViewport({scale});
  const canvas = $('#pdf-canvas');
  const boundedRatio = Math.min(ratio, Math.sqrt(16000000 / (viewport.width * viewport.height)));
  canvas.width = Math.floor(viewport.width * boundedRatio); canvas.height = Math.floor(viewport.height * boundedRatio);
  canvas.style.width = `${viewport.width}px`; canvas.style.height = `${viewport.height}px`;
  renderTask = page.render({canvasContext: canvas.getContext('2d'), viewport, transform: [boundedRatio, 0, 0, boundedRatio, 0, 0]});
  try { await renderTask.promise; } catch (e) { if (e.name !== 'RenderingCancelledException') throw e; }
  if (seq !== renderSequence) return;
  show('#viewer-message', false); $('#page-count').textContent = `${pageNumber} / ${pdf.numPages}`;
  $('#previous-page').disabled = pageNumber === 1; $('#next-page').disabled = pageNumber === pdf.numPages;
  $('#zoom-label').textContent = `${Math.round(zoom * 100)}%`;
  $('#zoom-out').disabled = zoom <= .5; $('#zoom-in').disabled = zoom >= 2;
}
let verificationRun = 0;
function verified(match) {
  $('#verify-result').className = match ? 'match' : 'mismatch';
  $('#verify-result').textContent = match ? '✓ Exact match · This is the scanned file.' : '✕ Different file · This copy does not match the scan.';
}
async function verifyFile(file) {
  const run = ++verificationRun;
  $('#verify-result').className = ''; $('#verify-result').textContent = 'Checking file…';
  try {
    const digest = sha256.create();
    for (let offset = 0; offset < file.size; offset += 1048576) {
      if (run !== verificationRun) return;
      digest.update(new Uint8Array(await file.slice(offset, offset + 1048576).arrayBuffer()));
    }
    const hash = Array.from(digest.digest(), b => b.toString(16).padStart(2, '0')).join('');
    if (run === verificationRun) verified(hash === report.sha256);
  } catch { $('#verify-result').textContent = 'Could not read this file. Please try again.'; }
}
async function verifyUrl(e) {
  e?.preventDefault(); const run = ++verificationRun; $('#verify-result').className = ''; $('#verify-result').textContent = 'Checking linked PDF…';
  try {
    const result = await api(`/api/scan/${id}/verify-link`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({url: $('#verify-url').value})});
    if (run === verificationRun) verified(result.matches);
  } catch (error) { if (run === verificationRun) $('#verify-result').textContent = error.message; }
}
async function removePdf() {
  $('#confirm-delete').disabled = true;
  try {
    await api(`/api/scan/${id}`, {method: 'DELETE', headers: {Authorization: `Bearer ${ownerToken}`}});
    try { localStorage.removeItem(`pdf-owner-${id}`); } catch {}
    location.replace('/?deleted=1');
  } catch (error) { $('#delete-error').textContent = error.message; $('#confirm-delete').disabled = false; }
}
if (id) {
  show('#report-view');
  const fragment = new URLSearchParams(location.hash.slice(1)); ownerToken = fragment.get('delete') || getToken(id);
  if (ownerToken) { storeToken(id, ownerToken); history.replaceState(null, '', location.pathname); }
  $('#share-button').onclick = () => copy(`${location.origin}/scan/${id}`).catch(e => notify(e.message));
  $('#copy-delete').onclick = () => copy(`${location.origin}/scan/${id}#delete=${encodeURIComponent(ownerToken)}`).catch(e => notify(e.message));
  $('#delete-button').onclick = () => $('#delete-dialog').showModal();
  $('#cancel-delete').onclick = () => $('#delete-dialog').close(); $('#confirm-delete').onclick = removePdf;
  $('#details-toggle').onclick = () => { const opened = $('#scan-details').hidden; show('#scan-details', opened); $('#details-toggle').setAttribute('aria-expanded', String(opened)); };
  $('#previous-page').onclick = () => { if (pageNumber > 1) { pageNumber--; renderPage(); } };
  $('#next-page').onclick = () => { if (pageNumber < pdf.numPages) { pageNumber++; renderPage(); } };
  $('#zoom-in').onclick = () => { zoom = Math.min(2, zoom + .25); renderPage(); };
  $('#zoom-out').onclick = () => { zoom = Math.max(.5, zoom - .25); renderPage(); };
  let resizeTimer; addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => renderPage(), 200); });
  $('#verify-file').onchange = e => e.target.files[0] && verifyFile(e.target.files[0]);
  bindDrop($('#verify-drop'), verifyFile, url => { $('#verify-url').value = url; verifyUrl(); });
  $('#verify-link-form').onsubmit = verifyUrl;
  loadReport();
} else {
  show('#upload-view');
  api('/api/config').then(data => { maxBytes = data.max_bytes; $('#max-size').textContent = sizeLabel(maxBytes); }).catch(() => {});
  $('#file-tab').onclick = () => tab('file'); $('#link-tab').onclick = () => tab('link');
  $('#upload-file').onchange = e => e.target.files[0] && selectFile(e.target.files[0]);
  bindDrop($('#upload-drop'), selectFile, url => { tab('link'); $('#upload-url').value = url; });
  $('#upload-form').onsubmit = upload;
  if (new URLSearchParams(location.search).has('deleted')) notify('PDF and scan report deleted');
}
icons(); addEventListener('DOMContentLoaded', icons);
