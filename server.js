require("dotenv").config();
const express = require("express");
const https = require("https");
const http = require("http");
const fs = require("fs");
const path = require("path");
const helmet = require("helmet");
const cors = require("cors");
const morgan = require("morgan");
const rateLimit = require("express-rate-limit");

const app = express();

const logDirectory = path.join(__dirname, "logs");
if (!fs.existsSync(logDirectory)) {
  fs.mkdirSync(logDirectory);
}
const logStream = fs.createWriteStream(path.join(logDirectory, "access.log"), {
  flags: "a",
});

app.use(helmet());
app.use(
  cors({
    origin: [
      "http://localhost:5500",
      "http://localhost:8080",
      "http://127.0.0.1:5500",
    ],
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"],
    credentials: true,
  }),
);
app.use(express.json());
app.use(morgan("combined", { stream: logStream }));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: "Demasiadas peticiones, intente más tarde",
});
app.use(limiter);

app.use((req, res, next) => {
  if (!req.secure) {
    const httpsUrl = `https://localhost:${process.env.PORT_HTTPS}${req.url}`;
    return res.redirect(httpsUrl);
  }
  next();
});

app.use("/api/auth", require("./routes/auth"));
app.use("/api/productos", require("./routes/products"));
app.use("/api/usuarios", require("./routes/users"));
app.use("/api/logs", require("./routes/admin"));

const options = {
  key: fs.readFileSync("./certs/key.pem"),
  cert: fs.readFileSync("./certs/cert.pem"),
};

http.createServer(app).listen(process.env.PORT, () => {
  console.log(
    `HTTP corriendo en puerto ${process.env.PORT} (Redirigiendo a HTTPS)`,
  );
});

https.createServer(options, app).listen(process.env.PORT_HTTPS, () => {
  console.log(`HTTPS corriendo en puerto ${process.env.PORT_HTTPS}`);
});
