const express = require("express");
const router = express.Router();
const pool = require("../config/db");
const { verifyToken, checkRole } = require("../middlewares/auth");

router.get("/", verifyToken, checkRole(["rol_admin"]), async (req, res) => {
  try {
    const result = await pool.query("SELECT id, username, role FROM usuarios");

    res.json({
      total: result.rowCount,
      usuarios: result.rows,
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Error al obtener la lista de usuarios" });
  }
});

router.delete(
  "/:id",
  verifyToken,
  checkRole(["rol_admin"]),
  async (req, res) => {
    const { id } = req.params;

    try {
      const userCheck = await pool.query(
        "SELECT role FROM usuarios WHERE id = $1",
        [id],
      );

      if (checkRole(["rol_admin"]))
        if (userCheck.rowCount === 0) {
          return res.status(404).json({ error: "Usuario no encontrado." });
        }

      const usuarioABorrar = userCheck.rows[0];

      if (usuarioABorrar.role === "rol_admin") {
        return res.status(403).json({
          error: "No se puede eliminar un usuario con rol admin",
        });
      }

      await pool.query("DELETE FROM usuarios WHERE id = $1", [id]);

      res.json({ message: "Usuario eliminado con éxito" });
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: "Error interno del servidor" });
    }
  },
);

module.exports = router;
