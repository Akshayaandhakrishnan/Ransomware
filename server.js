const express = require("express");
const multer = require("multer");
const path = require("path");
const { scanFile } = require("./detectRansom");

const app = express();

// Temporary upload storage
const upload = multer({
  dest: "/tmp/"
});

// Serve frontend files
app.use(express.static(__dirname));

// Home page
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

// Upload and scan
app.post("/scan", upload.single("file"), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({
        error: "No file uploaded"
      });
    }

    console.log("Scanning:", req.file.originalname);

    const result = await scanFile(req.file.path);

    console.log("Scan result:", result);

    const fileName = encodeURIComponent(req.file.originalname);

    if (result.detected) {
      const rules = encodeURIComponent(
        result.matches.map((m) => m.rule).join(", ")
      );

      return res.redirect(
        `/result.html?status=threat&file=${fileName}&rules=${rules}`
      );
    }

    return res.redirect(
      `/result.html?status=safe&file=${fileName}`
    );

  } catch (error) {
    console.error("Scan error:", error);

    return res.status(500).json({
      error: "Scanning failed",
      details: error.message
    });
  }
});

// IMPORTANT: Vercel uses the exported app
module.exports = app;