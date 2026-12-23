import satisfies from "semver/functions/satisfies.js";

const REQUIRED_NODE_VERSION = ">=24.7.0";

if (!satisfies(process.versions.node, REQUIRED_NODE_VERSION)) {
  throw new Error(
    `@handlewithcare/correct-hooks requires Node.js ${REQUIRED_NODE_VERSION} (running ${process.versions.node})`,
  );
}

export * as v1 from "./v1.js";
export * as v2 from "./v2.js";
export * as v3 from "./v3.js";
export * from "./v3.js";
