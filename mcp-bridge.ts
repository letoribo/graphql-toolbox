import { ApolloServer } from "@apollo/server";
import { startStandaloneServer } from "@apollo/server/standalone";
import { Neo4jGraphQL } from "@neo4j/graphql";
import { toGraphQLTypeDefs } from "@neo4j/introspector";
import * as neo4j from "neo4j-driver";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import * as dotenv from 'dotenv';

// Load environment variables
dotenv.config();

// ============================================================================
// ENVIRONMENT CONFIGURATION
// ============================================================================

// Validate and extract required environment variables
if (!process.env.JWT_SECRET) {
    throw new Error("JWT_SECRET environment variable is required");
}
if (!process.env.NEO_PASSWORD) {
    throw new Error("NEO_PASSWORD environment variable is required");
}

// Now TypeScript knows these are defined
const JWT_SECRET: string = process.env.JWT_SECRET as string;
const NEO4J_URI = process.env.NEO_URL || "bolt://localhost:7687";
const NEO4J_USER = process.env.NEO_USER || "neo4j";
const NEO4J_PASSWORD: string = process.env.NEO_PASSWORD as string;

// ============================================================================
// CONSTANTS
// ============================================================================

const BCRYPT_ROUNDS = 10;
const JWT_EXPIRES_IN = "24h";
const MIN_USERNAME_LENGTH = 3;
const MIN_PASSWORD_LENGTH = 8;
const SERVER_PORT = parseInt(process.env.PORT || "4000", 10);

// ============================================================================
// DATABASE CONSTRAINT HELPERS
// ============================================================================

async function ensureConstraints(driver: neo4j.Driver): Promise<void> {
    const session = driver.session();
    try {
        // Create unique constraint for User.username
        await session.run(`
            CREATE CONSTRAINT user_username_unique IF NOT EXISTS
            FOR (u:User) REQUIRE u.username IS UNIQUE
        `);
        console.log("✅ Database constraints verified");
    } catch (error: any) {
        console.warn("⚠️  Could not create constraints:", error.message);
    } finally {
        await session.close();
    }
}

// ============================================================================
// VALIDATION HELPERS
// ============================================================================

function validateUsername(username: string): void {
    if (!username || typeof username !== "string") {
        throw new Error("Username is required");
    }
    if (username.length < MIN_USERNAME_LENGTH) {
        throw new Error(`Username must be at least ${MIN_USERNAME_LENGTH} characters`);
    }
    if (!/^[a-zA-Z0-9_-]+$/.test(username)) {
        throw new Error("Username can only contain letters, numbers, underscores, and hyphens");
    }
}

function validatePassword(password: string): void {
    if (!password || typeof password !== "string") {
        throw new Error("Password is required");
    }
    if (password.length < MIN_PASSWORD_LENGTH) {
        throw new Error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
    }
}

// ============================================================================
// MAIN APPLICATION
// ============================================================================

async function start() {
    const driver = neo4j.driver(
        NEO4J_URI,
        neo4j.auth.basic(NEO4J_USER, NEO4J_PASSWORD)
    );

    try {
        // Verify database connectivity
        await driver.getServerInfo();
        console.log("✅ Connected to Neo4j database");

        // Ensure database constraints exist
        await ensureConstraints(driver);

        // Create session factory for introspection
        const sessionFactory = () => 
            driver.session({ defaultAccessMode: neo4j.session.READ });
        
        console.log("🔍 Introspecting Database...");
        const introspected = await toGraphQLTypeDefs(sessionFactory);

        // Check if introspection returned any meaningful schema
        const hasIntrospectedTypes = introspected && introspected.trim().length > 0;
        
        if (!hasIntrospectedTypes) {
            console.log("⚠️  Database is empty - using schema definitions only");
        }

        // ====================================================================
        // GRAPHQL TYPE DEFINITIONS
        // ====================================================================

        const authTypeDefs = `#graphql
            # JWT payload type
            type JWT @jwt {
                sub: String!
            }

            # Authentication response
            type AuthPayload {
                token: String!
                user: User!
            }

            # Concept type definition
            type Concept @node {
                id: BigInt!
                name: String!
                opposite: String
                pairId: BigInt!
                domain: String
                color: String
                x: BigInt
                y: BigInt
                z: BigInt
                antipodalConcepts: [Concept!]! @relationship(type: "ANTIPODAL", direction: OUT, properties: "AntipodalRelation")
            }

            # User type definition
            type User @node {
                username: String!
                hashed_password: String! 
                    @selectable(onRead: false)
                    @authorization(
                        validate: [{
                            operations: [READ, UPDATE],
                            where: { node: { username: "$jwt.sub" } }
                        }]
                    )
                created_at: DateTime
            }

            # Relationship properties for ANTIPODAL relationship
            type AntipodalRelation @relationshipProperties {
                semantic: Boolean
            }

            # Extend User with authorization for updates/deletes
            extend type User @authorization(
                validate: [{
                    operations: [UPDATE, DELETE],
                    where: { node: { username: "$jwt.sub" } }
                }]
            )

            # Protect Concept type - requires authentication
            extend type Concept @authentication

            # Custom authentication mutations
            type Mutation {
                signUp(username: String!, password: String!): AuthPayload
                signIn(username: String!, password: String!): AuthPayload
            }
        `;

        // ====================================================================
        // CUSTOM RESOLVERS
        // ====================================================================

        const resolvers = {
            Mutation: {
                /**
                 * User registration
                 */
                signUp: async (_root: any, { username, password }: any) => {
                    // Validate inputs
                    validateUsername(username);
                    validatePassword(password);

                    const session = driver.session();
                    try {
                        // Check if username already exists
                        const existingUser = await session.run(
                            "MATCH (u:User {username: $username}) RETURN u",
                            { username }
                        );

                        if (existingUser.records.length > 0) {
                            throw new Error("Username already exists");
                        }

                        // Hash password
                        const hashedPassword = await bcrypt.hash(password, BCRYPT_ROUNDS);

                        // Create user with constraint to prevent race conditions
                        const result = await session.run(
                            `CREATE (u:User {
                                username: $username, 
                                hashed_password: $hashedPassword, 
                                created_at: datetime()
                            }) 
                            RETURN u`,
                            { username, hashedPassword }
                        );

                        if (result.records.length === 0) {
                            throw new Error("Failed to create user");
                        }

                        const userRecord = result.records[0].get("u").properties;

                        // Format user data (convert Neo4j DateTime to ISO string)
                        const formattedUser = {
                            ...userRecord,
                            created_at: userRecord.created_at.toString(),
                            // Remove hashed_password from response
                            hashed_password: undefined
                        };

                        // Generate JWT token with expiration
                        const token = jwt.sign(
                            { sub: username },
                            JWT_SECRET,
                            { expiresIn: JWT_EXPIRES_IN }
                        );

                        console.log(`✅ User registered: ${username}`);
                        return { token, user: formattedUser };

                    } finally {
                        await session.close();
                    }
                },

                /**
                 * User authentication
                 */
                signIn: async (_root: any, { username, password }: any) => {
                    // Basic validation
                    if (!username || !password) {
                        throw new Error("Username and password are required");
                    }

                    const session = driver.session();
                    try {
                        // Find user
                        const result = await session.run(
                            "MATCH (u:User {username: $username}) RETURN u",
                            { username }
                        );

                        if (result.records.length === 0) {
                            throw new Error("Invalid username or password");
                        }

                        const user = result.records[0].get("u").properties;

                        // Verify password
                        const isValidPassword = await bcrypt.compare(
                            password,
                            user.hashed_password
                        );

                        if (!isValidPassword) {
                            throw new Error("Invalid username or password");
                        }

                        // Format user data
                        const formattedUser = {
                            ...user,
                            created_at: user.created_at?.toString(),
                            hashed_password: undefined
                        };

                        // Generate JWT token with expiration
                        const token = jwt.sign(
                            { sub: username },
                            JWT_SECRET,
                            { expiresIn: JWT_EXPIRES_IN }
                        );

                        console.log(`✅ User signed in: ${username}`);
                        return { token, user: formattedUser };

                    } finally {
                        await session.close();
                    }
                }
            }
        };

        // ====================================================================
        // NEO4J GRAPHQL SCHEMA
        // ====================================================================

        console.log("🛠️  Building Neo4j GraphQL Schema...");
        const neoSchema = new Neo4jGraphQL({
            typeDefs: [introspected, authTypeDefs],
            resolvers,
            driver,
            features: {
                authorization: {
                    key: JWT_SECRET
                }
            }
        });

        const schema = await neoSchema.getSchema();

        // ====================================================================
        // APOLLO SERVER
        // ====================================================================

        const server = new ApolloServer({
            schema,
            // Add introspection and playground settings based on environment
            introspection: process.env.NODE_ENV !== "production",
        });

        const { url } = await startStandaloneServer(server, {
            listen: { port: SERVER_PORT },
            context: async ({ req }) => {
                // Extract token from Authorization header
                // Supports both "Bearer <token>" and direct token formats
                const authHeader = req.headers.authorization || "";
                const token = authHeader.startsWith("Bearer ")
                    ? authHeader.substring(7)
                    : authHeader;

                return { token };
            },
        });

        console.log(`✅ GraphQL Server Ready: ${url}`);
        console.log(`🔐 Authentication: Enabled`);
        console.log(`📊 Introspection: ${process.env.NODE_ENV !== "production" ? "Enabled" : "Disabled"}`);

    } catch (error: any) {
        console.error("❌ CRITICAL STARTUP ERROR:");
        
        // Handle Neo4jGraphQL validation errors (array format)
        if (Array.isArray(error)) {
            error.forEach((err, i) => {
                console.error(`  [Error ${i + 1}]: ${err.message || err}`);
            });
        } else {
            console.error(`  ${error.message || error}`);
            if (error.stack) {
                console.error("\nStack trace:");
                console.error(error.stack);
            }
        }
        
        // Cleanup
        await driver.close();
        process.exit(1);
    }
}

// ============================================================================
// GRACEFUL SHUTDOWN
// ============================================================================

process.on("SIGINT", async () => {
    console.log("\n🛑 Shutting down gracefully...");
    process.exit(0);
});

process.on("SIGTERM", async () => {
    console.log("\n🛑 Shutting down gracefully...");
    process.exit(0);
});

// ============================================================================
// START APPLICATION
// ============================================================================

start().catch((error) => {
    console.error("Failed to start server:", error);
    process.exit(1);
});