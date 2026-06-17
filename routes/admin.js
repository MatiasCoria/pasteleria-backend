const express = require("express");
const router = express.Router();
const fs = require("fs");
const path = require("path");
const { verifyToken, checkRole } = require("../middlewares/auth");

router.get("/", verifyToken, checkRole(["rol_admin"]), (req, res) => {
  const logPath = path.join(__dirname, "../logs/access.log");

  if (!fs.existsSync(logPath)) {
    return res.status(404).json({
      message:
        "El archivo de logs no existe. Asegúrate de que Morgan esté funcionando.",
    });
  }

  fs.readFile(logPath, "utf8", (err, data) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: "Error al leer los logs" });
    }

    const lineas = data.trim().split("\n");

    const ultimosLogs = lineas.slice(-50).reverse();

    res.json({
      archivo: "access.log",
      total_lineas: lineas.length,
      logs: ultimosLogs,
    });
  });
});

module.exports = router;
