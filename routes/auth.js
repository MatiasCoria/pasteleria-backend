const express = require("express");
const router = express.Router();
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const pool = require("../config/db");
const { body, validationResult } = require("express-validator");
const rateLimit = require("express-rate-limit");

const authLimiter = rateLimit({
  windowMs: 20 * 60 * 1000,
  max: 10,
  message: {
    error: "Demasiados intentos, por favor intente en 20 minutos",
  },
});

router.post(
  "/register",
  authLimiter,
  [
    body("username")
      .trim()
      .matches(/^[a-zA-Z0-9]+$/)
      .withMessage("El nombre de usuario solo admite letras y números")
      .isLength({ min: 4 })
      .withMessage("Mínimo 4 caracteres"),

    body("email")
      .isEmail()
      .withMessage("Debe ser un email valido")
      .normalizeEmail(),

    body("password")
      .isLength({ min: 8 })
      .withMessage("La contraseña debe tener al menos 8 caracteres")
      .matches(/^[a-zA-Z0-9]+$/)
      .withMessage("La contraseña debe contener letras y/o números"),

    body("role")
      .optional()
      .isIn(["rol_cliente", "rol_empleado", "rol_admin"])
      .withMessage("El rol no es valido"),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return res.status(400).json({ errors: errors.array() });

    const { username, email, password, role } = req.body;

    try {
      const hash = await bcrypt.hash(password, 10);

      const query = `
            INSERT INTO usuarios (username, email, password, role) 
            VALUES ($1, $2, $3, $4) 
            RETURNING id, username, role;
        `;

      const result = await pool.query(query, [
        username,
        email,
        hash,
        role || "rol_cliente",
      ]);

      res.status(201).json({
        message: "Usuario creado con éxito",
        user: result.rows[0],
      });
    } catch (e) {
      console.error(e);
      res.status(400).json({
        error: "El nombre de usuario o el email ya están registrados",
      });
    }
  },
);

router.post(
  "/login",
  authLimiter,
  [
    body("username").trim().escape(),
    body("password").notEmpty().withMessage("La contraseña es obligatoria"),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return res.status(400).json({ errors: errors.array() });

    const { username, password } = req.body;

    try {
      const result = await pool.query(
        "SELECT * FROM usuarios WHERE username = $1",
        [username],
      );
      const user = result.rows[0];

      if (!user) {
        return res.status(401).json({ message: "Credenciales incorrectas" });
      }

      const validPassword = await bcrypt.compare(password, user.password);

      if (validPassword) {
        const token = jwt.sign(
          {
            id: user.id,
            username: user.username,
            role: user.role,
          },
          process.env.JWT_SECRET,
          { expiresIn: "1h" },
        );

        res.json({
          message: "Bienvenido a la Pasteleria",
          token: token,
          user: { username: user.username, role: user.role },
        });
      } else {
        res.status(401).json({ message: "Credenciales incorrectas" });
      }
    } catch (e) {
      res.status(500).json({ error: "Error en el servidor" });
    }
  },
);

module.exports = router;
