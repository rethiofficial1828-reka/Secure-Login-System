/**
 * Server entry point — loads environment variables via dotenv and starts Express.
 */

require("dotenv").config();

const { createApp } = require("./app");

const PORT = Number(process.env.PORT) || 3000;
const { app } = createApp();

app.listen(PORT, "127.0.0.1", () => {
  console.log(`Secure Login System running on localhost:${PORT}`);
});
