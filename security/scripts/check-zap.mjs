import { readFileSync } from "node:fs";

const report = JSON.parse(readFileSync(process.argv[2] ?? "security/zap-report.json", "utf8"));
const high = (report.site ?? []).flatMap((site) => site.alerts ?? [])
  .filter((alert) => ["High", "Critical"].includes(alert.riskdesc?.split(" ")[0] ?? ""));

if (high.length > 0) {
  console.error("ZAP high/critical alerts:");
  for (const alert of high) console.error(`- ${alert.alert}: ${alert.riskdesc}`);
  process.exit(1);
}
