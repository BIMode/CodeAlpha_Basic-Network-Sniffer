/**
 * 📋 table.js
 * Manages the live-updating packet table in the Network Sniffer UI.
 */

(function() {
  const tableBody = document.getElementById('packet-table-body');
  const tableWrapper = document.querySelector('.table-wrapper');
  
  // Storage for all packets during the session (max 1000 in memory, 300 in DOM)
  const maxInMemory = 2000;
  const maxInDOM = 300;
  
  let packetsMap = new Map();
  let packetIdsOrder = [];
  let selectedRowId = null;

  // Auto-scroll toggle lock
  let autoScrollEnabled = true;

  // Track user scrolling to toggle lock
  tableWrapper.addEventListener('scroll', () => {
    // If scrolled near bottom, autoScroll is enabled
    const tolerance = 40;
    const isNearBottom = (tableWrapper.scrollHeight - tableWrapper.scrollTop) <= (tableWrapper.clientHeight + tolerance);
    autoScrollEnabled = isNearBottom;
  });

  /**
   * Helper to format bytes to human readable form
   */
  function formatBytes(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  /**
   * Maps protocol to lower-case badge class
   */
  function getProtoClass(protocol) {
    const p = protocol.toUpperCase();
    if (['TCP', 'UDP', 'ICMP', 'DNS', 'HTTP', 'HTTPS', 'ARP'].includes(p)) {
      return p.toLowerCase();
    }
    return 'other';
  }

  window.SnifferTable = {
    /**
     * Inserts a parsed packet into the table.
     */
    addPacket: function(packet) {
      if (packet.id === -1) {
        // System/Error message row
        const errRow = document.createElement('tr');
        errRow.style.color = 'var(--neon-red)';
        errRow.innerHTML = `
          <td colspan="8" style="white-space: normal; padding: 1rem; background: rgba(255, 51, 102, 0.05)">
            <i class="fa-solid fa-triangle-exclamation"></i> ${packet.payload_text}
          </td>
        `;
        tableBody.appendChild(errRow);
        tableWrapper.scrollTop = tableWrapper.scrollHeight;
        return;
      }

      // Add to internal session buffer
      packetsMap.set(packet.id, packet);
      packetIdsOrder.push(packet.id);

      // Enforce maximum memory limit
      if (packetsMap.size > maxInMemory) {
        const oldestId = packetIdsOrder.shift();
        packetsMap.delete(oldestId);
      }

      // Create new table row
      const tr = document.createElement('tr');
      tr.id = `pkt-row-${packet.id}`;
      tr.className = 'packet-row';
      
      // Highlight if it's the currently inspected packet
      if (selectedRowId === packet.id) {
        tr.classList.add('selected');
      }

      // Protocol class badge
      const protoClass = getProtoClass(packet.protocol);

      // Build human-readable display labels
      // If hostname differs from IP, show both. Otherwise show just IP.
      function buildLabel(host, ip, port) {
        const hasHostname = host && host !== ip && host !== 'N/A';
        const portStr = port !== null ? `<span style="color: var(--neon-cyan); font-size: 0.8em;">:${port}</span>` : '';
        if (hasHostname) {
          return `<span style="font-weight: 600;">${host}${portStr}</span>
                  <br><span style="font-size: 0.72em; color: var(--text-muted); font-family: 'JetBrains Mono', monospace;">${ip}</span>`;
        }
        return `${ip}${portStr}`;
      }

      const srcLabel = buildLabel(packet.src_host, packet.src_ip, packet.src_port);
      const dstLabel = buildLabel(packet.dst_host, packet.dst_ip, packet.dst_port);
      const srcTitle = packet.src_port !== null ? `${packet.src_ip}:${packet.src_port}` : packet.src_ip;
      const dstTitle = packet.dst_port !== null ? `${packet.dst_ip}:${packet.dst_port}` : packet.dst_ip;
      const flagsDisplay = packet.flags || '-';

      // Insert columns
      tr.innerHTML = `
        <td style="color: var(--text-muted); font-weight: 500;">${packet.id}</td>
        <td style="color: var(--text-secondary);">${packet.time}</td>
        <td title="${srcTitle}" style="overflow: hidden; max-width: 220px; line-height: 1.4;">${srcLabel}</td>
        <td style="text-align: center; color: var(--neon-cyan); opacity: 0.7;"><i class="fa-solid fa-arrow-right"></i></td>
        <td title="${dstTitle}" style="overflow: hidden; max-width: 220px; line-height: 1.4;">${dstLabel}</td>
        <td><span class="proto-badge ${protoClass}">${packet.protocol}</span></td>
        <td style="font-weight: 600;">${packet.length} B</td>
        <td style="color: var(--text-secondary); text-overflow: ellipsis; overflow: hidden; max-width: 150px;">${flagsDisplay}</td>
      `;

      // Event: row click to inspect packet
      tr.addEventListener('click', () => {
        // Deselect previous selection
        if (selectedRowId !== null) {
          const prevRow = document.getElementById(`pkt-row-${selectedRowId}`);
          if (prevRow) prevRow.classList.remove('selected');
        }

        // Apply new selection
        selectedRowId = packet.id;
        tr.classList.add('selected');

        // Trigger inspector panel
        if (window.SnifferInspector) {
          window.SnifferInspector.open(packet);
        }
      });

      // Append row to DOM
      tableBody.appendChild(tr);

      // Keep DOM size under maximum limit for performance
      while (tableBody.children.length > maxInDOM) {
        tableBody.removeChild(tableBody.firstChild);
      }

      // Scroll to bottom if lock is enabled
      if (autoScrollEnabled) {
        tableWrapper.scrollTop = tableWrapper.scrollHeight;
      }
    },

    /**
     * Gets a packet by ID from the session cache.
     */
    getPacket: function(id) {
      return packetsMap.get(parseInt(id));
    },

    /**
     * Clears the UI table rows and internal cache.
     */
    clear: function() {
      tableBody.innerHTML = '';
      packetsMap.clear();
      packetIdsOrder = [];
      selectedRowId = null;
      autoScrollEnabled = true;
      
      // Close inspector panel if open
      if (window.SnifferInspector) {
        window.SnifferInspector.close();
      }
    }
  };
})();
