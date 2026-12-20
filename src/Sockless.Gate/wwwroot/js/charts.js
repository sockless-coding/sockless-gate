// Draws every <canvas data-chart>, also in content that htmx puts in later. Colours and fonts come from the theme's CSS variables.
(() => {
  const style = getComputedStyle(document.documentElement);
  const token = name => style.getPropertyValue(name).trim();
  const accent = alpha => `rgb(${token('--sl-accent-rgb')} / ${alpha})`;
  const full = n => n.toLocaleString('en-US');
  const short = n => (n < 10000 ? full(n) : new Intl.NumberFormat('en-US', { notation: 'compact' }).format(n));

  Chart.defaults.color = token('--sl-text-secondary');
  Chart.defaults.font.family = token('--sl-font-mono');
  Chart.defaults.font.size = 11;
  Chart.defaults.animation = false;

  // A hairline at the hovered time, so a reader aims at a moment instead of at a thin line.
  const crosshair = {
    id: 'crosshair',
    afterDatasetsDraw(chart) {
      const active = chart.tooltip?.getActiveElements()[0];
      if (!active || chart.config.type !== 'line') return;
      const { ctx, chartArea } = chart;
      ctx.save();
      ctx.strokeStyle = token('--sl-text-secondary');
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(active.element.x, chartArea.top);
      ctx.lineTo(active.element.x, chartArea.bottom);
      ctx.stroke();
      ctx.restore();
    },
  };

  const draw = () => {
    for (const chart of Object.values(Chart.instances))
      if (!chart.canvas.isConnected) chart.destroy();
    for (const canvas of document.querySelectorAll('canvas[data-chart]')) {
      if (Chart.getChart(canvas)) continue;
      const data = JSON.parse(canvas.dataset.chart);
      const line = data.type === 'line';
      const last = data.values.length - 1; // still running, so it is always lower than it will be
      new Chart(canvas, {
        type: data.type,
        plugins: [crosshair],
        data: {
          labels: data.labels,
          datasets: [{
            data: data.values,
            borderColor: accent(1), borderWidth: line ? 2 : 0, borderJoinStyle: 'round', borderCapStyle: 'round',
            backgroundColor: line ? accent(0.1) : accent(1), hoverBackgroundColor: line ? accent(0.1) : token('--sl-accent-hover'),
            segment: line ? { borderDash: s => (s.p1DataIndex === last ? [4, 4] : undefined) } : undefined,
            fill: line, pointRadius: 0, pointHoverRadius: 4, pointHoverBackgroundColor: accent(1),
            pointHoverBorderColor: token('--sl-card'), pointHoverBorderWidth: 2,
            maxBarThickness: 24, borderRadius: { topLeft: 4, topRight: 4 }, categoryPercentage: 1, barPercentage: 0.8,
          }],
        },
        options: {
          maintainAspectRatio: false,
          interaction: { mode: 'index', intersect: false },
          scales: {
            x: { grid: { display: false }, border: { color: token('--sl-border') }, ticks: { maxTicksLimit: 8, maxRotation: 0, autoSkipPadding: 16 } },
            y: { beginAtZero: true, suggestedMax: 4, border: { display: false }, grid: { color: token('--sp-steel-dark') }, ticks: { maxTicksLimit: 5, precision: 0, callback: short } },
          },
          plugins: {
            legend: { display: false },
            tooltip: {
              backgroundColor: 'rgb(13 13 13 / 0.92)', borderColor: accent(0.3), borderWidth: 1, cornerRadius: 3, padding: 10, displayColors: false,
              titleColor: token('--sl-text-secondary'), bodyColor: token('--sl-text-heading'), bodyFont: { size: 13 },
              callbacks: { title: items => items[0].label + (items[0].dataIndex === last ? ', so far' : ''), label: item => `${full(item.parsed.y)} ${data.name}` },
            },
          },
        },
      });
    }
  };

  // Canvas text doesn't update when a font arrives later.
  const font = document.fonts.load('11px "Roboto Mono"').catch(() => {});
  htmx.onLoad(() => font.then(draw));
})();
