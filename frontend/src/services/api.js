import axios from "axios";

const api = axios.create({
    baseURL: "/api",
    timeout: 120000,
});

export async function checkHealth() {
    const response = await api.get("/health");
    return response.data;
}

export async function scanFile(file, offline = false) {
    const formData = new FormData();
    formData.append("file", file);

    const response = await api.post(
        `/scan/hybrid?offline=${offline}`,
        formData
    );

    return response.data;
}