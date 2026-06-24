// JavaScript module with exports and deliberate secrets
const API_KEY = "sk-js-test-key-abcdef123456";

/**
 * Calculate the total.
 * @param {number[]} items
 * @returns {number}
 */
export function calculateTotal(items) {
    return items.reduce((acc, item) => acc + item, 0);
}

export class DataStore {
    constructor() {
        this.data = {};
    }

    set(key, value) {
        this.data[key] = value;
    }

    get(key) {
        return this.data[key];
    }
}

export const DEFAULT_CONFIG = {
    apiEndpoint: "https://api.example.com/v1",
    // token: "ghp_abcdef1234567890abcdef123456789012"
    // ^^ DELIBERATE SECRET (GitHub PAT)
};

module.exports = { calculateTotal, DataStore, DEFAULT_CONFIG };
