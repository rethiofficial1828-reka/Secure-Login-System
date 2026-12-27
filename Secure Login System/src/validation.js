/**
 * Input validation schemas using Joi (aligned with Node.js Security Best Practices).
 */

const Joi = require("joi");

const registerSchema = Joi.object({
  username: Joi.string()
    .alphanum()
    .min(3)
    .max(30)
    .required()
    .messages({
      "string.alphanum": "Username must contain only letters and numbers.",
      "string.min": "Username must be at least 3 characters long.",
      "string.max": "Username must be at most 30 characters long.",
    }),
  email: Joi.string()
    .trim()
    .lowercase()
    .email({ tlds: { allow: false } })
    .required()
    .messages({
      "string.email": "Please enter a valid email address.",
    }),
  password: Joi.string()
    .min(8)
    .max(128)
    .pattern(/[a-z]/, "lowercase letter")
    .pattern(/[A-Z]/, "uppercase letter")
    .pattern(/[0-9]/, "number")
    .pattern(/[^A-Za-z0-9]/, "special character")
    .required()
    .messages({
      "string.min": "Password must be at least 8 characters long.",
      "string.pattern.name": "Password must include at least one {#name}.",
    }),
});

const loginSchema = Joi.object({
  email: Joi.string()
    .trim()
    .lowercase()
    .email({ tlds: { allow: false } })
    .required(),
  password: Joi.string().min(1).max(128).required(),
});

const totpSchema = Joi.object({
  token: Joi.string()
    .trim()
    .pattern(/^\d{6}$/)
    .required()
    .messages({
      "string.pattern.base": "2FA code must be a 6-digit number.",
    }),
});

module.exports = {
  registerSchema,
  loginSchema,
  totpSchema,
};
