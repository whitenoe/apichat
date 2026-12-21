import pg from "pg";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

const { Client } = pg;

const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            ...corsHeaders,
            "Content-Type": "application/json"
        }
    });
}

async function readBody(request) {
    try {
        return await request.json();
    } catch {
        return null;
    }
}

async function withDb(env, callback) {
    const client = new Client({
        connectionString: env.HYPERDRIVE.connectionString
    });

    try {
        await client.connect();
        return await callback(client);
    } finally {
        await client.end().catch(() => {});
    }
}

function signToken(user, secret) {
    return jwt.sign(
        {
            sub: String(user.id),
            username: user.username
        },
        secret,
        { expiresIn: "30d" }
    );
}

function publicUser(user) {
    return {
        id: user.id,
        username: user.username,
        display_name: user.display_name,
        avatar_url: user.avatar_url,
        last_seen_at: user.last_seen_at
    };
}

function authRequired(request, secret) {
    const authorization = request.headers.get("Authorization") || "";
    const token = authorization.replace(/^Bearer\s+/i, "");

    if (!token) {
        return null;
    }

    try {
        return jwt.verify(token, secret);
    } catch {
        return null;
    }
}

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;

        if (method === "OPTIONS") {
            return new Response(null, {
                status: 204,
                headers: corsHeaders
            });
        }

        if (path === "/health" && method === "GET") {
            return json({
                success: true,
                service: "node-chat-cloudflare",
                status: "running"
            });
        }

        if (path === "/health/db" && method === "GET") {
            try {
                const result = await withDb(env, client =>
                    client.query(
                        "SELECT NOW() AS server_time, current_database() AS database"
                    )
                );

                return json({
                    success: true,
                    database: result.rows[0].database,
                    server_time: result.rows[0].server_time
                });
            } catch (error) {
                console.error("Database error:", error);
                return json({
                    success: false,
                    error: "Database connection failed"
                }, 500);
            }
        }

        if (!path.startsWith("/api/")) {
            return json({ error: "Not found" }, 404);
        }

        if (!env.JWT_SECRET) {
            return json({ error: "Server configuration error" }, 500);
        }

        // REGISTER
        if (path === "/api/auth/register" && method === "POST") {
            const body = await readBody(request);

            if (!body) {
                return json({ error: "Invalid JSON body" }, 400);
            }

            const {
                username,
                display_name,
                email,
                password
            } = body;

            if (
                !/^[a-zA-Z0-9_]{3,40}$/.test(username || "") ||
                !display_name ||
                !/^\S+@\S+\.\S+$/.test(email || "") ||
                (password || "").length < 8
            ) {
                return json({
                    error: "Username (3-40 chars), display name, valid email and password (min 8 chars) are required"
                }, 400);
            }

            try {
                const hash = await bcrypt.hash(password, 12);

                const result = await withDb(env, client =>
                    client.query(
                        `INSERT INTO users
                        (username, display_name, email, password_hash)
                        VALUES ($1, $2, $3, $4)
                        RETURNING id, username, display_name, email,
                                  avatar_url, last_seen_at`,
                        [
                            username,
                            display_name,
                            email.toLowerCase(),
                            hash
                        ]
                    )
                );

                const user = result.rows[0];

                return json({
                    user,
                    token: signToken(user, env.JWT_SECRET)
                }, 201);

            } catch (error) {
                if (error.code === "23505") {
                    return json({
                        error: "Username or email already exists"
                    }, 409);
                }

                console.error("Register error:", error);
                return json({ error: "Registration failed" }, 500);
            }
        }

        // LOGIN
        if (path === "/api/auth/login" && method === "POST") {
            const body = await readBody(request);

            if (!body) {
                return json({ error: "Invalid JSON body" }, 400);
            }

            const { email, password } = body;

            try {
                const user = await withDb(env, async client => {
                    const result = await client.query(
                        "SELECT * FROM users WHERE email=$1",
                        [(email || "").toLowerCase()]
                    );

                    if (
                        !result.rowCount ||
                        !(await bcrypt.compare(
                            password || "",
                            result.rows[0].password_hash
                        ))
                    ) {
                        return null;
                    }

                    const update = await client.query(
                        `UPDATE users
                         SET last_seen_at=NOW()
                         WHERE id=$1
                         RETURNING last_seen_at`,
                        [result.rows[0].id]
                    );

                    return {
                        ...result.rows[0],
                        last_seen_at: update.rows[0].last_seen_at
                    };
                });

                if (!user) {
                    return json({
                        error: "Email or password is incorrect"
                    }, 401);
                }

                return json({
                    user: publicUser(user),
                    token: signToken(user, env.JWT_SECRET)
                });

            } catch (error) {
                console.error("Login error:", error);
                return json({ error: "Login failed" }, 500);
            }
        }

        // AUTHENTICATION FOR THE REMAINING ENDPOINTS
        const auth = authRequired(request, env.JWT_SECRET);

        if (!auth) {
            return json({
                error: "Invalid or expired token"
            }, 401);
        }

        // GET PROFILE
        if (path === "/api/me" && method === "GET") {
            try {
                const result = await withDb(env, client =>
                    client.query(
                        `SELECT id, username, display_name, email,
                                avatar_url, last_seen_at
                         FROM users WHERE id=$1`,
                        [auth.sub]
                    )
                );

                if (!result.rowCount) {
                    return json({ error: "User not found" }, 404);
                }

                return json({
                    user: result.rows[0]
                });

            } catch (error) {
                console.error("Profile error:", error);
                return json({ error: "Failed to get profile" }, 500);
            }
        }

        // SEARCH USERS
        if (path === "/api/users" && method === "GET") {
            try {
                const term = `%${(url.searchParams.get("q") || "").trim()}%`;

                const result = await withDb(env, client =>
                    client.query(
                        `SELECT id, username, display_name,
                                avatar_url, last_seen_at
                         FROM users
                         WHERE id<>$1
                           AND (username ILIKE $2 OR display_name ILIKE $2)
                         ORDER BY display_name
                         LIMIT 30`,
                        [auth.sub, term]
                    )
                );

                return json({
                    users: result.rows
                });

            } catch (error) {
                console.error("User search error:", error);
                return json({ error: "Failed to search users" }, 500);
            }
        }

        return json({ error: "Not found" }, 404);
    }
};
