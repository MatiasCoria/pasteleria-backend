const express = require("express");
const router = express.Router();
const pool = require("../config/db");
const { verifyToken, checkRole } = require("../middlewares/auth");
const { body, validationResult } = require("express-validator");
const sanitizeHtml = require("sanitize-html");

router.get("/", verifyToken, async (req, res) => {
  const result = await pool.query("SELECT * FROM productos");
  res.json(result.rows);
});

router.get("/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query("SELECT * FROM productos WHERE id = $1", [
      id,
    ]);

    if (result.rows.length === 0) {
      return res.status(404).json({ message: "El producto no existe" });
    }

    res.json(result.rows[0]);
  } catch (e) {
    res.status(500).json({ error: "Error al obtener el producto" });
  }
});

router.post(
  "/",
  verifyToken,
  checkRole(["rol_empleado"]),
  [
    body("nombre")
      .trim()
      .notEmpty()
      .withMessage("El nombre es obligatorio")
      .matches(/^[a-zA-Z0-9áéíóúÁÉÍÓÚñÑ\s]+$/)
      .withMessage("El nombre contiene caracteres no permitidos"),
    body("descripcion").trim().escape().isLength({ min: 8 }),
    body("precio")
      .isFloat({ min: 0 })
      .withMessage("El precio debe ser un número positivo"),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return res.status(400).json({ errors: errors.array() });

    const { nombre, descripcion, precio } = req.body;
    const descripcionSegura = sanitizeHtml(descripcion);
    const result = await pool.query(
      "INSERT INTO productos (nombre, descripcion, precio) VALUES ($1, $2, $3) RETURNING *",
      [nombre, descripcionSegura, precio],
    );
    res.status(201).json(result.rows[0]);
  },
);

router.delete(
  "/:id",
  verifyToken,
  checkRole(["rol_empleado"]),
  async (req, res) => {
    const { id } = req.params;
    try {
      const result = await pool.query(
        "DELETE FROM productos WHERE id = $1 RETURNING *",
        [id],
      );
      if (result.rows.length == 0)
        return res.status(400).json({ message: "El producto no existe" });
      res.json({ message: "Producto eliminado correctamente" });
    } catch (e) {
      res.status(500).json({ error: "No se puede eliminar" });
    }
  },
);

module.exports = router;
