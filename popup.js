document.getElementById('scanPageBtn').addEventListener('click', async () => {
  const statusCard = document.getElementById('statusCard');
  const statusIcon = document.getElementById('statusIcon');
  const statusText = document.getElementById('statusText');
  const scanBtn = document.getElementById('scanPageBtn');
  const reportLinkContainer = document.getElementById('reportLinkContainer');
  const reportUrl = document.getElementById('reportUrl');

  // Naya scan start hone par pichla link chupa do
  reportLinkContainer.style.display = "none";

  // 1. Get current active tab URL
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) {
    statusText.innerText = "❌ Is page ko scan nahi kiya ja sakta!";
    return;
  }

  // 2. Set UI to Loading State
  statusCard.className = "status-card loading";
  statusIcon.innerText = "⏳";
  statusText.innerText = "Scanning page via VirusTotal core... (Smart Polling)";
  scanBtn.disabled = true;
  scanBtn.innerText = "Analyzing...";

  // 3. Send message to background worker
  chrome.runtime.sendMessage({ action: "scanCurrentPage", url: tab.url }, (response) => {
    
    if (chrome.runtime.lastError) {
      statusCard.className = "status-card";
      statusIcon.innerText = "❌";
      statusText.innerText = "Connection error! Extension ko reload karein.";
      resetButton(scanBtn);
      return;
    }

    // 4. Handle Response dynamically
    if (response && response.success) {
      
      // Agar website whitelisted hai to report link nahi dikhana
      if (response.whitelisted) {
        reportLinkContainer.style.display = "none";
        statusCard.className = "status-card safe";
        statusIcon.innerText = "🛡️";
        statusText.innerText = "✅ SAFE! Yeh ek trusted/verified website hai.";
      } else {
        // Normal API Scan Response
        if (response.analysisId) {
          const reportId = response.analysisId.split('-')[1];
          if (reportId) {
            reportUrl.href = `https://www.virustotal.com/gui/url/${reportId}/detection`;
            reportLinkContainer.style.display = "block"; // Report link dikhao
          }
        }

        if (response.dangerous > 0) {
          // DANGER STATE
          statusCard.className = "status-card danger";
          statusIcon.innerText = "🚨";
          statusText.innerText = `DANGER! Is page par ${response.dangerous} threats detect hue hain.`;
        } else {
          // SAFE STATE
          statusCard.className = "status-card safe";
          statusIcon.innerText = "🛡️";
          statusText.innerText = "✅ SAFE! Security engines ke mutabiq yeh website bilkul clean hai.";
        }
      }
    } else {
      // FAILURE STATE
      statusCard.className = "status-card";
      statusIcon.innerText = "⚠️";
      statusText.innerText = response.error ? response.error : "Scan fail ho gaya!";
    }
    
    resetButton(scanBtn);
  });
});

function resetButton(btn) {
  btn.disabled = false;
  btn.innerText = "Scan Current Page";
}