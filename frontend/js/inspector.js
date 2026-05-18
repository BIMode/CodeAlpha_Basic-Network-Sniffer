/**
 * 🔍 inspector.js
 * Manages the slide-out Packet Inspector details sidebar.
 */

(function() {
  const panel = document.getElementById('inspector-panel');
  const closeBtn = document.getElementById('btn-inspector-close');
  
  // Element references for packet metadata fields
  const inspId = document.getElementById('insp-id');
  const inspTime = document.getElementById('insp-time');
  const inspProto = document.getElementById('insp-proto');
  const inspLen = document.getElementById('insp-len');
  const inspSrc = document.getElementById('insp-src');
  const inspDst = document.getElementById('insp-dst');
  const inspTtl = document.getElementById('insp-ttl');
  const inspFlags = document.getElementById('insp-flags');
  const inspStack = document.getElementById('insp-stack');
  const inspPayload = document.getElementById('insp-payload-content');

  // Tab buttons
  const tabBtnText = document.getElementById('tab-btn-text');
  const tabBtnHex = document.getElementById('tab-btn-hex');

  // Currently inspected packet
  let currentPacket = null;
  let activeTab = 'text'; // 'text' | 'hex'

  /**
   * Closes the inspector sidebar
   */
  function closePanel() {
    panel.classList.remove('open');
    currentPacket = null;
  }

  /**
   * Refreshes the raw payload text/hex display based on the active tab selection
   */
  function renderPayload() {
    if (!currentPacket) return;

    const hasPayload = currentPacket.payload_text && currentPacket.payload_text.trim() !== "";
    
    if (!hasPayload) {
      inspPayload.innerHTML = '<div class="no-payload">No raw payload data available in this packet.</div>';
      return;
    }

    if (activeTab === 'text') {
      // Escape HTML to prevent XSS issues in payload preview
      const escaped = currentPacket.payload_text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
      inspPayload.innerHTML = escaped;
    } else {
      inspPayload.innerHTML = currentPacket.payload_hex || 'No hex dump available.';
    }
  }

  // Bind close event handler
  closeBtn.addEventListener('click', closePanel);

  // Tab selection events
  tabBtnText.addEventListener('click', () => {
    activeTab = 'text';
    tabBtnText.classList.add('active');
    tabBtnHex.classList.remove('active');
    renderPayload();
  });

  tabBtnHex.addEventListener('click', () => {
    activeTab = 'hex';
    tabBtnHex.classList.add('active');
    tabBtnText.classList.remove('active');
    renderPayload();
  });

  window.SnifferInspector = {
    /**
     * Slides open the inspector panel and populates all packet metadata.
     */
    open: function(packet) {
      currentPacket = packet;
      
      // Populate fields
      inspId.textContent = packet.id;
      inspTime.textContent = packet.time;
      inspProto.textContent = packet.protocol;
      inspLen.textContent = `${packet.length} Bytes`;
      
      // Build hostname + IP display helper
      function buildInspDisplay(host, ip, port) {
        const hasHostname = host && host !== ip && host !== 'N/A';
        const portStr = port !== null ? `:${port}` : '';
        if (hasHostname) {
          return `<span style="font-weight:700; color: var(--text-primary);">${host}${portStr}</span>
                  <br><span style="font-size:0.78em; color: var(--text-muted); font-family:'JetBrains Mono',monospace;">${ip}</span>`;
        }
        return `${ip}${portStr}`;
      }

      inspSrc.innerHTML = buildInspDisplay(packet.src_host, packet.src_ip, packet.src_port);
      inspDst.innerHTML = buildInspDisplay(packet.dst_host, packet.dst_ip, packet.dst_port);
      
      inspTtl.textContent = packet.ttl !== null ? packet.ttl : 'N/A';
      inspFlags.textContent = packet.flags || 'None';
      
      // Layer stack display (e.g. Ethernet -> IP -> TCP)
      if (packet.layers && packet.layers.length > 0) {
        inspStack.textContent = packet.layers.join(' ➔ ');
      } else {
        inspStack.textContent = 'Unknown';
      }

      // Populate raw data view
      renderPayload();

      // Open slide panel
      panel.classList.add('open');
    },

    /**
     * Closes the inspector sidebar panel safely.
     */
    close: function() {
      closePanel();
    }
  };
})();
