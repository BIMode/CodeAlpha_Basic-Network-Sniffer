/**
 * 🚀 app.js
 * Main frontend orchestrator that links WebSocket connections, REST APIs,
 * charts, table renderers, and control button actions.
 */

document.addEventListener('DOMContentLoaded', () => {
  // DOM Elements
  const ifaceSelect = document.getElementById('interface-select');
  const filterInput = document.getElementById('filter-input');
  const btnStart = document.getElementById('btn-start');
  const btnStop = document.getElementById('btn-stop');
  const captureStatus = document.getElementById('capture-status');
  const statusText = document.getElementById('status-text');
  
  // Stats Counters
  const statTotal = document.getElementById('stat-total');
  const statTcp = document.getElementById('stat-tcp');
  const statUdp = document.getElementById('stat-udp');
  const statData = document.getElementById('stat-data');
  const ppsCounter = document.getElementById('pps-counter');

  // Toolbar Actions
  const btnClear = document.getElementById('btn-clear');
  const btnExportCsv = document.getElementById('btn-export-csv');
  const btnExportPcap = document.getElementById('btn-export-pcap');

  // Internal sniffer tracking state
  let totalPackets = 0;
  let tcpPackets = 0;
  let udpPackets = 0;
  let totalBytes = 0;
  
  // Real-time Traffic throughput speed trackers
  let ppsInterval = null;
  let packetsThisSecond = 0;

  // Initialize Socket.io Connection to Flask backend
  // Runs on the same origin (127.0.0.1:5000)
  const socket = io();

  // Load available interfaces on load
  fetchInterfaces();
  fetchStatus();

  /**
   * Helper to format raw bytes into human readable sizes
   */
  function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  /**
   * Fetches active Windows interfaces and populates the dropdown
   */
  function fetchInterfaces() {
    fetch('/api/interfaces')
      .then(res => res.json())
      .then(data => {
        if (data.success && data.interfaces.length > 0) {
          ifaceSelect.innerHTML = '';
          data.interfaces.forEach(iface => {
            const opt = document.createElement('option');
            opt.value = iface.id;
            opt.textContent = `${iface.name} [IP: ${iface.ip}]`;
            // Auto-select standard interfaces with active IP address
            if (iface.ip !== 'No IP' && iface.ip !== '127.0.0.1' && iface.ip !== '0.0.0.0') {
              opt.selected = true;
            }
            ifaceSelect.appendChild(opt);
          });
        } else {
          ifaceSelect.innerHTML = '<option value="auto">Auto-detect default</option>';
        }
      })
      .catch(err => {
        console.error('Failed to load interfaces:', err);
        ifaceSelect.innerHTML = '<option value="auto">Auto-detect default</option>';
      });
  }

  /**
   * Checks backend server state to synchronize UI (e.g. on browser reload)
   */
  function fetchStatus() {
    fetch('/api/status')
      .then(res => res.json())
      .then(data => {
        if (data.success && data.is_running) {
          setUiState(true);
        } else {
          setUiState(false);
        }
      })
      .catch(err => console.error('Failed to get status:', err));
  }

  /**
   * Toggles the UI state styles between Sniffing and Idle
   */
  function setUiState(isRunning) {
    if (isRunning) {
      btnStart.style.display = 'none';
      btnStop.style.display = 'inline-flex';
      captureStatus.classList.add('status-active');
      statusText.textContent = 'Sniffing...';
      ifaceSelect.disabled = true;
      filterInput.disabled = true;
      
      // Start Real-time packets throughput loop
      startThroughputCounter();
    } else {
      btnStart.style.display = 'inline-flex';
      btnStop.style.display = 'none';
      captureStatus.classList.remove('status-active');
      statusText.textContent = 'Stopped';
      ifaceSelect.disabled = false;
      filterInput.disabled = false;
      
      // Stop Real-time throughput calculations
      stopThroughputCounter();
    }
  }

  /**
   * Tracks packets throughput speed count per second
   */
  function startThroughputCounter() {
    if (ppsInterval) clearInterval(ppsInterval);
    ppsInterval = setInterval(() => {
      // Push speed point to Line Chart
      if (window.SnifferCharts) {
        window.SnifferCharts.addTrafficPoint(packetsThisSecond);
      }
      ppsCounter.textContent = `${packetsThisSecond} packets/s`;
      // Reset tick count
      packetsThisSecond = 0;
    }, 1000);
  }

  function stopThroughputCounter() {
    if (ppsInterval) {
      clearInterval(ppsInterval);
      ppsInterval = null;
    }
    ppsCounter.textContent = '0 packets/s';
    packetsThisSecond = 0;
  }

  // --- API BUTTON CALLS ---

  // Start Capture Button
  btnStart.addEventListener('click', () => {
    const selectedIface = ifaceSelect.value;
    const filterText = filterInput.value;

    fetch('/api/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        interface: selectedIface,
        filter: filterText
      })
    })
    .then(res => res.json())
    .then(data => {
      if (data.success) {
        setUiState(true);
      } else {
        alert('Start Error: ' + data.message);
      }
    })
    .catch(err => alert('Network error starting sniffer: ' + err));
  });

  // Stop Capture Button
  btnStop.addEventListener('click', () => {
    fetch('/api/stop', { method: 'POST' })
      .then(res => res.json())
      .then(data => {
        if (data.success) {
          setUiState(false);
        }
      })
      .catch(err => alert('Error stopping sniffer: ' + err));
  });

  // Clear Table Data Button
  btnClear.addEventListener('click', () => {
    fetch('/api/clear', { method: 'POST' })
      .then(res => res.json())
      .then(data => {
        if (data.success) {
          // Clear variables
          totalPackets = 0;
          tcpPackets = 0;
          udpPackets = 0;
          totalBytes = 0;

          // Clear text elements
          statTotal.textContent = '0';
          statTcp.textContent = '0';
          statUdp.textContent = '0';
          statData.textContent = '0 B';

          // Reset charts and tables
          if (window.SnifferCharts) window.SnifferCharts.reset();
          if (window.SnifferTable) window.SnifferTable.clear();
        }
      })
      .catch(err => console.error('Error clearing buffer:', err));
  });

  // Export PCAP File Download
  btnExportPcap.addEventListener('click', () => {
    if (totalPackets === 0) {
      alert("No packets captured to export. Start capture first!");
      return;
    }
    window.location.href = '/api/export/pcap';
  });

  // Export CSV Spreadsheet Download
  btnExportCsv.addEventListener('click', () => {
    if (totalPackets === 0) {
      alert("No packets captured to export. Start capture first!");
      return;
    }
    window.location.href = '/api/export/csv';
  });

  // --- WEBSOCKET EVENT HANDLING ---

  socket.on('packet', (parsedPkt) => {
    // Increment rates
    packetsThisSecond++;
    
    if (parsedPkt.id === -1) {
      // System error packet row, send directly to table renderer
      if (window.SnifferTable) {
        window.SnifferTable.addPacket(parsedPkt);
      }
      setUiState(false); // Stop sniffing due to crash/permissions issue
      return;
    }

    // Accumulate total metrics
    totalPackets++;
    totalBytes += parsedPkt.length;

    // Check transport layers
    const proto = parsedPkt.protocol.toUpperCase();
    if (proto === 'TCP' || proto === 'HTTP' || proto === 'HTTPS') {
      tcpPackets++;
    } else if (proto === 'UDP' || proto === 'DNS' || proto === 'DHCP') {
      udpPackets++;
    }

    // Update Counter elements in DOM
    statTotal.textContent = totalPackets;
    statTcp.textContent = tcpPackets;
    statUdp.textContent = udpPackets;
    statData.textContent = formatBytes(totalBytes);

    // Feed to live views
    if (window.SnifferCharts) {
      window.SnifferCharts.addProtocol(parsedPkt.protocol);
    }
    if (window.SnifferTable) {
      window.SnifferTable.addPacket(parsedPkt);
    }
  });

  // Reconnection warning alerts
  socket.on('disconnect', () => {
    console.warn('Socket connection lost. Reconnecting...');
    statusText.textContent = 'Disconnected';
    captureStatus.classList.remove('status-active');
  });

  socket.on('connect', () => {
    fetchStatus();
  });
});
