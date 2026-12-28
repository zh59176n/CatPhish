// background.js — service worker for Google Safe Browsing API calls and badge updates.

try {
  importScripts('config.js');
} catch (_) {
  console.warn('CatPhish: config.js not found, so only local checks will run. See README.md.');
}
importScripts('analyzer.js');
const SAFE_BROWSING_KEY = typeof SAFE_BROWSING_API_KEY === 'string' ? SAFE_BROWSING_API_KEY : '';
const WHOIS_KEY = typeof WHOAPI_KEY === 'string' ? WHOAPI_KEY : '';
const SAFE_BROWSING_ENDPOINT = 'https://safebrowsing.googleapis.com/v5/urls:search';
const DEFAULT_CACHE_TTL = 5 * 60 * 1000;

const urlCache = new Map();

// Optional AWS backend (see backend/README.md). When set, lookups go through it and the
// extension needs no API keys of its own.
const API_URL = typeof CATPHISH_API_URL === 'string' ? CATPHISH_API_URL.replace(/\/+$/, '') : '';
const backendCache = new Map(); // url → { promise, ts }

function postToBackend(path, body) {
  return fetch(`${API_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
}

// Returns { safeBrowsing, domainAge }. Caches the promise so both checks share one request.
function checkBackend(url) {
  const cached = backendCache.get(url);
  if (cached && Date.now() - cached.ts < DEFAULT_CACHE_TTL) return cached.promise;

  const promise = postToBackend('/check', { url })
    .then((resp) => {
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      return resp.json();
    })
    .catch(() => {
      backendCache.delete(url);
      const failed = { checked: false, reason: 'backend_error' };
      return { safeBrowsing: failed, domainAge: failed };
    });
  backendCache.set(url, { promise, ts: Date.now() });
  return promise;
}

function parseCacheDuration(str) {
  const seconds = parseFloat(str);
  return isNaN(seconds) ? DEFAULT_CACHE_TTL : seconds * 1000;
}

async function checkSafeBrowsing(url, apiKey) {
  if (API_URL) return (await checkBackend(url)).safeBrowsing;
  if (!apiKey) return { checked: false, reason: 'no_key' };

  const cached = urlCache.get(url);
  if (cached && Date.now() - cached.ts < cached.ttl) return cached.result;

  try {
    const query = new URLSearchParams({ key: apiKey, urls: url, alt: 'json' });
    const resp = await fetch(`${SAFE_BROWSING_ENDPOINT}?${query}`);

    if (!resp.ok) return { checked: false, reason: 'api_error', status: resp.status };

    const data = await resp.json();
    const threats = data.threats || [];
    const isThreat = threats.length > 0;
    const threatTypes = [...new Set(threats.flatMap((t) => t.threatTypes || []))];
    const ttl = parseCacheDuration(data.cacheDuration);
    const result = { checked: true, isThreat, threatTypes };
    urlCache.set(url, { result, ts: Date.now(), ttl });
    return result;
  } catch (_) {
    return { checked: false, reason: 'network_error' };
  }
}

function updateBadge(tabId, isThreat, localLevel) {
  if (isThreat) {
    chrome.action.setBadgeText({ text: '!', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#c53030', tabId });
  } else if (localLevel === 'High') {
    chrome.action.setBadgeText({ text: '!', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#dd6b20', tabId });
  } else if (localLevel === 'Medium') {
    chrome.action.setBadgeText({ text: '~', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#d69e2e', tabId });
  } else {
    chrome.action.setBadgeText({ text: '', tabId });
  }
}

const contentSignals = new Map(); // tabId → signals[]
const domainAgeCache = new Map(); // domain → { result, ts }
const DOMAIN_AGE_CACHE_TTL = 24 * 60 * 60 * 1000;

async function checkDomainAge(domain, url) {
  if (API_URL) return (await checkBackend(url)).domainAge;
  if (!WHOIS_KEY) return { checked: false };

  const cached = domainAgeCache.get(domain);
  if (cached && Date.now() - cached.ts < DOMAIN_AGE_CACHE_TTL) return cached.result;

  try {
    const resp = await fetch(
      `https://api.whoapi.com/?apikey=${encodeURIComponent(WHOIS_KEY)}&r=whois&domain=${encodeURIComponent(domain)}`
    );
    if (!resp.ok) return { checked: false, reason: 'api_error' };
    const data = await resp.json();
    // WhoAPI reports success as status 0 (string or number)
    if (data.status == null || Number(data.status) !== 0 || !data.date_created) return { checked: false, reason: 'no_data' };
    const ageInDays = Math.floor((Date.now() - new Date(data.date_created).getTime()) / 86400000);
    const result = { checked: true, ageInDays, dateCreated: data.date_created };
    domainAgeCache.set(domain, { result, ts: Date.now() });
    return result;
  } catch (_) {
    return { checked: false, reason: 'network_error' };
  }
}

const INTERNAL_PREFIXES = ['chrome://', 'chrome-extension://', 'about:', 'edge://', 'moz-extension://'];

function getCoreDomainFromUrl(url) {
  try {
    const parts = new URL(url).hostname.split('.');
    return parts.length > 2 ? parts.slice(-2).join('.') : parts.join('.');
  } catch (_) { return ''; }
}

// Both popup toggles apply here too: while either is off, nothing is sent automatically.
async function isAutoScanOn() {
  const settings = await chrome.storage.local.get({ autoScan: true, analysisEnabled: true });
  return settings.autoScan && settings.analysisEnabled;
}

function hasHighSignal(tabId) {
  return (contentSignals.get(tabId) || []).some((s) => s.severity === 'high');
}

async function scanTab(tabId, url) {
  if (!url || INTERNAL_PREFIXES.some((p) => url.startsWith(p)) || !(await isAutoScanOn())) {
    chrome.action.setBadgeText({ text: '', tabId });
    return;
  }
  const local = analyzeUrl(url);
  updateBadge(tabId, false, hasHighSignal(tabId) ? 'High' : local.level);

  const [sb, age] = await Promise.all([
    checkSafeBrowsing(url, SAFE_BROWSING_KEY),
    checkDomainAge(getCoreDomainFromUrl(url), url)
  ]);

  // read page signals again: they can arrive while the lookups are running
  const newDomain = age.checked && age.ageInDays < 30;
  updateBadge(tabId, sb.isThreat || false, newDomain || hasHighSignal(tabId) ? 'High' : local.level);
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;
  scanTab(tabId, tab.url);
});

chrome.tabs.onRemoved.addListener((tabId) => contentSignals.delete(tabId));

chrome.tabs.onActivated.addListener(({ tabId }) => {
  chrome.tabs.get(tabId, (tab) => {
    if (chrome.runtime.lastError || !tab.url) return;
    scanTab(tabId, tab.url);
  });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'CONTENT_SIGNALS') {
    const tabId = sender.tab?.id;
    if (tabId != null) {
      contentSignals.set(tabId, message.signals);
      if (hasHighSignal(tabId)) scanTab(tabId, sender.tab.url);
    }
    return;
  }

  if (message.type === 'GET_CONTENT_SIGNALS') {
    sendResponse(contentSignals.get(message.tabId) || []);
    return true;
  }

  if (message.type === 'GET_DOMAIN_AGE') {
    checkDomainAge(message.domain || '', message.url).then(sendResponse);
    return true;
  }

  if (message.type === 'GET_BACKEND_STATUS') {
    sendResponse({ enabled: Boolean(API_URL) });
    return;
  }

  if (message.type === 'SUBMIT_REPORT') {
    const { url, level, score } = message;
    postToBackend('/reports', { url, level, score })
      .then((resp) => sendResponse({ ok: resp.ok }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === 'CHECK_SAFE_BROWSING') {
    const { url, tabId, localLevel } = message;
    checkSafeBrowsing(url, SAFE_BROWSING_KEY).then((result) => {
      if (tabId != null) updateBadge(tabId, result.isThreat, hasHighSignal(tabId) ? 'High' : localLevel);
      sendResponse(result);
    });
    return true;
  }
});
