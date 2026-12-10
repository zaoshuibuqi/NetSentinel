(() => {
    "use strict";

    const WIDTH = 1000;
    const HEIGHT = 230;
    const PAD = { top: 18, right: 14, bottom: 22, left: 54 };

    function formatValue(value, series) {
        if (series === "byte_count") {
            const units = ["B", "KiB", "MiB", "GiB", "TiB"];
            let size = Number(value);
            let index = 0;
            while (Math.abs(size) >= 1024 && index < units.length - 1) {
                size /= 1024;
                index += 1;
            }
            return `${size.toFixed(index ? 1 : 0)} ${units[index]}`;
        }
        return new Intl.NumberFormat().format(value);
    }

    function formatTime(microseconds) {
        return new Date(Number(microseconds) / 1000).toISOString()
            .replace("T", " ")
            .slice(0, 16);
    }

    function svgElement(name, attributes = {}) {
        const node = document.createElementNS("http://www.w3.org/2000/svg", name);
        Object.entries(attributes).forEach(([key, value]) => {
            node.setAttribute(key, value);
        });
        return node;
    }

    function draw(container, series) {
        const svg = container.querySelector(".chart-svg");
        const caption = container.querySelector(".chart-caption");
        const values = JSON.parse(container.dataset.trafficChart || "[]");
        svg.replaceChildren();
        caption.replaceChildren();
        if (!values.length) {
            const text = svgElement("text", {
                x: WIDTH / 2,
                y: HEIGHT / 2,
                "text-anchor": "middle",
                fill: "#7a8d94",
                "font-size": "13",
            });
            text.textContent = "暂无趋势数据";
            svg.append(text);
            return;
        }

        const data = values.map((item) => ({
            x: Number(item.bucket_start_us),
            y: Number(item[series] || 0),
        }));
        const maxY = Math.max(...data.map((item) => item.y), 1);
        const minX = data[0].x;
        const maxX = data[data.length - 1].x;
        const chartWidth = WIDTH - PAD.left - PAD.right;
        const chartHeight = HEIGHT - PAD.top - PAD.bottom;
        const xPosition = (value) => (
            PAD.left + (
                maxX === minX
                    ? chartWidth / 2
                    : ((value - minX) / (maxX - minX)) * chartWidth
            )
        );
        const yPosition = (value) => (
            PAD.top + chartHeight - (value / maxY) * chartHeight
        );

        for (let index = 0; index < 5; index += 1) {
            const y = PAD.top + (chartHeight / 4) * index;
            svg.append(svgElement("line", {
                x1: PAD.left,
                x2: WIDTH - PAD.right,
                y1: y,
                y2: y,
                stroke: "#e7edef",
                "stroke-width": "1",
            }));
        }

        const points = data.map((item) => `${xPosition(item.x)},${yPosition(item.y)}`);
        const areaPoints = [
            `${xPosition(data[0].x)},${PAD.top + chartHeight}`,
            ...points,
            `${xPosition(data[data.length - 1].x)},${PAD.top + chartHeight}`,
        ].join(" ");
        svg.append(svgElement("polygon", {
            points: areaPoints,
            fill: "#dceff0",
            opacity: "0.8",
        }));
        svg.append(svgElement("polyline", {
            points: points.join(" "),
            fill: "none",
            stroke: "#138f91",
            "stroke-width": "2.2",
            "stroke-linejoin": "round",
            "stroke-linecap": "round",
        }));
        data.forEach((item) => {
            svg.append(svgElement("circle", {
                cx: xPosition(item.x),
                cy: yPosition(item.y),
                r: data.length === 1 ? "5" : "2.5",
                fill: "#138f91",
            }));
        });

        const yLabel = svgElement("text", {
            x: 4,
            y: PAD.top + 4,
            fill: "#7a8d94",
            "font-size": "10",
        });
        yLabel.textContent = formatValue(maxY, series);
        svg.append(yLabel);
        const zeroLabel = svgElement("text", {
            x: 4,
            y: PAD.top + chartHeight + 4,
            fill: "#7a8d94",
            "font-size": "10",
        });
        zeroLabel.textContent = "0";
        svg.append(zeroLabel);

        const start = document.createElement("span");
        start.textContent = formatTime(minX);
        const end = document.createElement("span");
        end.textContent = formatTime(maxX);
        caption.append(start, end);
    }

    document.querySelectorAll("[data-traffic-chart]").forEach((container) => {
        const chartPanel = container.closest(".chart-panel");
        const buttons = chartPanel
            ? chartPanel.querySelectorAll("[data-chart-switch] button")
            : [];
        let activeSeries = "packet_count";
        draw(container, activeSeries);
        buttons.forEach((button) => {
            button.addEventListener("click", () => {
                activeSeries = button.dataset.series;
                buttons.forEach((candidate) => candidate.classList.toggle(
                    "active",
                    candidate === button,
                ));
                draw(container, activeSeries);
            });
        });
    });
})();
