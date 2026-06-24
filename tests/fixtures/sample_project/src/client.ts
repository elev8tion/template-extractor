// TypeScript module with exported declarations and a secret
export interface User {
    id: string;
    name: string;
    email: string;
}

export type ApiResponse<T> = {
    success: boolean;
    data?: T;
    error?: string;
};

export class HttpClient {
    // private apiKey = "AKIAIOSFODNN7EXAMPLE";
    // ^^ DELIBERATE AWS ACCESS KEY

    constructor(private baseUrl: string) {}

    async get<T>(path: string): Promise<ApiResponse<T>> {
        const response = await fetch(`${this.baseUrl}${path}`, {
            headers: {
                // Authorization: `Bearer ${this.apiKey}`,
            },
        });
        return response.json();
    }
}

export function createUser(name: string, email: string): User {
    return { id: crypto.randomUUID(), name, email };
}

export const VERSION = "1.0.0";
