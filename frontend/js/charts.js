/**
 * 📊 charts.js
 * Manages the Chart.js visualizations for the Network Sniffer dashboard.
 */

(function() {
  const ctxProto = document.getElementById('protocolChart').getContext('2d');
  const ctxTraffic = document.getElementById('trafficChart').getContext('2d');
  
  // Protocol colors mapped to CSS variables
  const colors = {
    TCP: '#3b82f6',
    UDP: '#10b981',
    ICMP: '#f97316',
    DNS: '#8b5cf6',
    HTTP: '#eab308',
    HTTPS: '#06b6d4',
    ARP: '#6b7280',
    OTHER: '#ec4899'
  };

  // Internal counts store
  let protocolCounts = {
    TCP: 0,
    UDP: 0,
    ICMP: 0,
    DNS: 0,
    HTTP: 0,
    HTTPS: 0,
    ARP: 0,
    OTHER: 0
  };

  // Real-time Traffic rolling window data (max 20 points)
  const maxTrafficPoints = 20;
  let trafficLabels = Array(maxTrafficPoints).fill('');
  let trafficData = Array(maxTrafficPoints).fill(0);

  // Initialize Donut Chart
  const protocolChart = new Chart(ctxProto, {
    type: 'doughnut',
    data: {
      labels: Object.keys(protocolCounts),
      datasets: [{
        data: Object.values(protocolCounts),
        backgroundColor: Object.values(colors),
        borderWidth: 1,
        borderColor: 'rgba(255, 255, 255, 0.05)'
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: 'right',
          labels: {
            color: '#9ca3af',
            font: {
              family: 'Inter',
              size: 11
            },
            boxWidth: 12
          }
        }
      },
      cutout: '65%'
    }
  });

  // Initialize Line Chart (Traffic rate)
  const trafficChart = new Chart(ctxTraffic, {
    type: 'line',
    data: {
      labels: trafficLabels,
      datasets: [{
        label: 'Packets/sec',
        data: trafficData,
        borderColor: '#00f5ff',
        borderWidth: 2,
        pointBackgroundColor: '#00f5ff',
        pointRadius: 0,
        pointHoverRadius: 4,
        fill: true,
        backgroundColor: 'rgba(0, 245, 255, 0.05)',
        tension: 0.4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false }
      },
      scales: {
        x: {
          grid: { display: false },
          ticks: { color: '#6b7280' }
        },
        y: {
          min: 0,
          grid: { color: 'rgba(255, 255, 255, 0.05)' },
          ticks: {
            color: '#6b7280',
            stepSize: 5
          }
        }
      }
    }
  });

  // Expose charts functions globally
  window.SnifferCharts = {
    /**
     * Increments the count of a protocol and updates the chart.
     */
    addProtocol: function(protoName) {
      const cleanProto = protoName.toUpperCase();
      if (protocolCounts.hasOwnProperty(cleanProto)) {
        protocolCounts[cleanProto]++;
      } else {
        protocolCounts['OTHER']++;
      }
      
      // Update data array
      protocolChart.data.datasets[0].data = Object.values(protocolCounts);
      protocolChart.update('none'); // Update without full animations for performance
    },

    /**
     * Pushes a new data point to the rolling traffic line chart.
     */
    addTrafficPoint: function(packetsCount) {
      // Get current local time
      const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      
      // Push & shift data
      trafficLabels.push(timeStr);
      trafficData.push(packetsCount);
      
      if (trafficLabels.length > maxTrafficPoints) {
        trafficLabels.shift();
        trafficData.shift();
      }
      
      trafficChart.data.labels = trafficLabels;
      trafficChart.data.datasets[0].data = trafficData;
      
      // Keep vertical scale responsive
      const maxVal = Math.max(...trafficData);
      trafficChart.options.scales.y.suggestedMax = maxVal > 10 ? maxVal + 5 : 10;
      
      trafficChart.update('none');
    },

    /**
     * Resets charts back to their initial state.
     */
    reset: function() {
      // Reset protocol map
      for (let key in protocolCounts) {
        protocolCounts[key] = 0;
      }
      protocolChart.data.datasets[0].data = Object.values(protocolCounts);
      protocolChart.update();

      // Reset traffic line chart
      trafficLabels = Array(maxTrafficPoints).fill('');
      trafficData = Array(maxTrafficPoints).fill(0);
      trafficChart.data.labels = trafficLabels;
      trafficChart.data.datasets[0].data = trafficData;
      trafficChart.update();
    }
  };
})();
