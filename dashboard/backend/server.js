const express = require("express");
const fs = require("fs");
const cors = require("cors");

const app = express();
app.use(cors());

const LOG_FILE = "c:/Users/mohan/OneDrive/Desktop/AI_NGFW/logs/firewall_integration.log";

app.get("/metrics", (req, res) => {
  let block = 0, flag = 0, allow = 0;
  const lines = fs.readFileSync(LOG_FILE, "utf-8").split("\n");
  lines.forEach(line => {
    if (line.includes("BLOCK")) block++;
    else if (line.includes("FLAG")) flag++;
    else if (line.includes("ALLOW")) allow++;
  });
  res.json({ BLOCK: block, FLAG: flag, ALLOW: allow });
});

app.get("/recent", (req, res) => {
  const lines = fs.readFileSync(LOG_FILE, "utf-8").split("\n").slice(-200);
  const recent = [];
  lines.forEach(line => {
    // Only include plain text decision lines, skip JSON dumps
    if ((line.includes("BLOCK") || line.includes("FLAG") || line.includes("ALLOW")) 
        && !line.includes("{")) {
      recent.push({
        action: line.split("|")[0].trim(),   // e.g. "ALLOW"
        details: line.trim()                 // full line
      });
    }
  });
  res.json(recent);
});

app.listen(5000, () => console.log("Backend running on port 5000"));