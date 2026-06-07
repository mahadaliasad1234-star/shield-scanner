const VT_API_KEY = "7c921d119acafb9eff77b895d3ca233af93516f1c7db1882116f71af84b190cf";

// Smart Whitelist: In websites ke liye API requests bypass ho jayengi
const WHITELIST = [
  "google.com",
  "youtube.com",
  "facebook.com",
  "twitter.com",
  "instagram.com",
  "linkedin.com",
  "github.com",
  "tradingview.com",
  "binance.com",
  "wikipedia.org"
];

// URL se domain nikalne ka clean function
function getDomain(url) {
  try {
    const parsed = new URL(url);
    return parsed.hostname.replace("www.", "");
  } catch (e) {
    return null;
  }
}

// Context Menu Setup
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "scanLink",
    title: "Scan with Shield",
    contexts: ["link"]
  });
});

// Right-click scan logic
chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId === "scanLink") {
    const targetLink = info.linkUrl;
    const domain = getDomain(targetLink);

    // Whitelist Check
    if (domain && WHITELIST.includes(domain)) {
      showNotification("✅ LINK IS SAFE (Whitelisted)", `${domain} trusted website hai, scan ki zaroorat nahi.`);
      return;
    }

    showNotification("Shield Scanner", "VirusTotal se link scan kiya ja raha hai...");
    
    const analysisId = await sendToVirusTotal(targetLink);
    if (analysisId) {
      const result = await pollReport(analysisId);
      if (result === null) {
        showNotification("⚠️ Incomplete Scan", "VirusTotal ne zyada time liya.");
      } else if (result > 0) {
        showNotification("🚨 DANGER! SCAM LINK", `${result} engines ne isay dangerous kaha hai!`);
      } else {
        showNotification("✅ LINK IS SAFE", "Yeh link bilkul safe hai.");
      }
    } else {
      showNotification("Scan Failed", "API se response nahi mila.");
    }
  }
});

// Popup se message receive karne ka listener
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "scanCurrentPage") {
    handlePopupScan(request.url).then(result => {
      sendResponse(result);
    });
    return true; 
  }
});

// Popup scan handling with Whitelist check
async function handlePopupScan(url) {
  const domain = getDomain(url);
  
  // Agar website whitelist mein hai to direct safe return karo bina API call kiye
  if (domain && WHITELIST.includes(domain)) {
    return { success: true, dangerous: 0, analysisId: null, whitelisted: true };
  }

  const analysisId = await sendToVirusTotal(url);
  if (!analysisId) return { success: false, error: "API submission failed" };
  
  const dangerous = await pollReport(analysisId);
  if (dangerous === null) {
    return { success: false, error: "VirusTotal timeout. Phir koshish karein." };
  }
  
  return { success: true, dangerous: dangerous, analysisId: analysisId };
}

// VirusTotal ko URL bhejna
async function sendToVirusTotal(urlToScan) {
  try {
    const response = await fetch("https://www.virustotal.com/api/v3/urls", {
      method: "POST",
      headers: {
        "x-apikey": VT_API_KEY,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({ url: urlToScan })
    });
    const data = await response.json();
    return data.data ? data.data.id : null;
  } catch (err) {
    return null;
  }
}

// Smart Polling Function
async function pollReport(analysisId) {
  const maxAttempts = 6;
  const delayBetweenAttempts = 3000;

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      const res = await fetch(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, {
        method: "GET",
        headers: { "x-apikey": VT_API_KEY }
      });
      const report = await res.json();
      
      if (report.data && report.data.attributes && report.data.attributes.status === "completed") {
        const stats = report.data.attributes.stats;
        return stats.malicious + stats.suspicious;
      }
    } catch (err) {
      console.error("Polling error:", err);
    }
    await new Promise(resolve => setTimeout(resolve, delayBetweenAttempts));
  }
  return null;
}

function showNotification(title, message) {
  chrome.notifications.create({
    type: "basic",
    iconUrl: "popup.html",
    title: title,
    message: message,
    priority: 2
  });
}