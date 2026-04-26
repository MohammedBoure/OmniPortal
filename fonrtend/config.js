// config.js
const CONFIG = {
    HOST: 'http://qylad-server.duckdns.org'
    //HOST: 'http://127.0.0.1'
};

// Helper function to build the full API URL dynamically
function getApiUrl(port) {
    return `${CONFIG.HOST}:${port}`;
}