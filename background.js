// background.js — service worker for Google Safe Browsing API calls and badge updates.

importScripts('config.js');
importScripts('analyzer.js');
const SAFE_BROWSING_ENDPOINT = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
const THREAT_TYPES = ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'];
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
    const resp = await fetch(`${SAFE_BROWSING_ENDPOINT}?key=${encodeURIComponent(apiKey)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'catphish', clientVersion: '0.1' },
        threatInfo: {
          threatTypes: THREAT_TYPES,
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }]
        }
      })
    });

    if (!resp.ok) return { checked: false, reason: 'api_error', status: resp.status };

    const data = await resp.json();
    const isThreat = Array.isArray(data.matches) && data.matches.length > 0;
    const threatTypes = isThreat ? data.matches.map((m) => m.threatType) : [];
    // respect per-match cacheDuration from the API; use the shortest to be safe
    const ttl = isThreat
      ? Math.min(...data.matches.map((m) => parseCacheDuration(m.cacheDuration)))
      : DEFAULT_CACHE_TTL;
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
const tabDomainAge = new Map(); // tabId → domainAge result
const DOMAIN_AGE_CACHE_TTL = 24 * 60 * 60 * 1000;

async function checkDomainAge(domain, url) {
  if (API_URL) return (await checkBackend(url)).domainAge;
  if (!WHOAPI_KEY) return { checked: false };

  const cached = domainAgeCache.get(domain);
  if (cached && Date.now() - cached.ts < DOMAIN_AGE_CACHE_TTL) return cached.result;

  try {
    const resp = await fetch(
      `https://api.whoapi.com/?apikey=${encodeURIComponent(WHOAPI_KEY)}&r=whois&domain=${encodeURIComponent(domain)}`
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

async function scanTab(tabId, url) {
  if (!url || INTERNAL_PREFIXES.some((p) => url.startsWith(p))) {
    chrome.action.setBadgeText({ text: '', tabId });
    return;
  }
  const local = analyzeUrl(url);
  updateBadge(tabId, false, local.level);

  const domain = getCoreDomainFromUrl(url);
  const [sb, age] = await Promise.all([
    checkSafeBrowsing(url, SAFE_BROWSING_API_KEY),
    checkDomainAge(domain, url)
  ]);

  if (age.checked) tabDomainAge.set(tabId, age);

  const newDomain = age.checked && age.ageInDays < 30;
  const effectiveLevel = newDomain ? 'High' : local.level;
  updateBadge(tabId, sb.isThreat || false, effectiveLevel);
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;
  scanTab(tabId, tab.url);
});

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
      const hasHighSignal = message.signals.some((s) => s.severity === 'high');
      if (hasHighSignal) {
        chrome.tabs.get(tabId, (tab) => {
          if (chrome.runtime.lastError || !tab.url) return;
          const local = analyzeUrl(tab.url);
          updateBadge(tabId, false, 'High');
          checkSafeBrowsing(tab.url, SAFE_BROWSING_API_KEY).then((sb) => {
            updateBadge(tabId, sb.isThreat || false, 'High');
          });
        });
      }
    }
    return;
  }

  if (message.type === 'GET_CONTENT_SIGNALS') {
    sendResponse(contentSignals.get(message.tabId) || []);
    return true;
  }

  if (message.type === 'GET_DOMAIN_AGE') {
    const cached = tabDomainAge.get(message.tabId);
    if (cached) { sendResponse(cached); return true; }
    checkDomainAge(message.domain || '', message.url).then((result) => {
      if (result.checked) tabDomainAge.set(message.tabId, result);
      sendResponse(result);
    });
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
    checkSafeBrowsing(url, SAFE_BROWSING_API_KEY).then((result) => {
      if (tabId != null) updateBadge(tabId, result.isThreat, localLevel);
      sendResponse(result);
    });
    return true;
  }
});
