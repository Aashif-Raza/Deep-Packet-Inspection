/**
 * SNI Extractor - Parses TLS Client Hello to extract Server Name Indication and other App Headers
 */

class SNIExtractor {
    static CONTENT_TYPE_HANDSHAKE = 0x16;
    static HANDSHAKE_CLIENT_HELLO = 0x01;
    static EXTENSION_SNI = 0x0000;
    static SNI_TYPE_HOSTNAME = 0x00;

    static isTLSClientHello(payload, length) {
        if (length < 9) return false;
        
        if (payload[0] !== this.CONTENT_TYPE_HANDSHAKE) return false;
        
        const version = payload.readUInt16BE(1);
        if (version < 0x0300 || version > 0x0304) return false;
        
        const recordLength = payload.readUInt16BE(3);
        if (recordLength > length - 5) return false;
        
        if (payload[5] !== this.HANDSHAKE_CLIENT_HELLO) return false;
        
        return true;
    }
    
    static extract(payload, length) {
        if (!this.isTLSClientHello(payload, length)) {
            return null;
        }
        
        // Skip TLS record header (5 bytes)
        let offset = 5;
        
        // Handshake length (3 bytes)
        const handshakeLength = (payload[offset + 1] << 16) | (payload[offset + 2] << 8) | payload[offset + 3];
        offset += 4;
        
        // Client Hello body (skip version 2 bytes, random 32 bytes)
        offset += 34;
        
        if (offset >= length) return null;
        const sessionIdLength = payload[offset];
        offset += 1 + sessionIdLength;
        
        if (offset + 2 > length) return null;
        const cipherSuitesLength = payload.readUInt16BE(offset);
        offset += 2 + cipherSuitesLength;
        
        if (offset >= length) return null;
        const compressionMethodsLength = payload[offset];
        offset += 1 + compressionMethodsLength;
        
        if (offset + 2 > length) return null;
        const extensionsLength = payload.readUInt16BE(offset);
        offset += 2;
        
        let extensionsEnd = offset + extensionsLength;
        if (extensionsEnd > length) {
            extensionsEnd = length; // Truncated but try
        }
        
        while (offset + 4 <= extensionsEnd) {
            const extensionType = payload.readUInt16BE(offset);
            const extensionLength = payload.readUInt16BE(offset + 2);
            offset += 4;
            
            if (offset + extensionLength > extensionsEnd) break;
            
            if (extensionType === this.EXTENSION_SNI) {
                if (extensionLength < 5) break;
                
                const sniListLength = payload.readUInt16BE(offset);
                if (sniListLength < 3) break;
                
                const sniType = payload[offset + 2];
                const sniLength = payload.readUInt16BE(offset + 3);
                
                if (sniType !== this.SNI_TYPE_HOSTNAME) break;
                if (sniLength > extensionLength - 5) break;
                
                // Extract hostname string
                return payload.subarray(offset + 5, offset + 5 + sniLength).toString('utf8');
            }
            offset += extensionLength;
        }
        return null;
    }
}

class QUICSNIExtractor {
    static isQUICInitial(payload, length) {
        if (length < 5) return false;
        
        const firstByte = payload[0];
        if ((firstByte & 0x80) === 0) return false; // Long header form
        
        return true;
    }
    
    static extract(payload, length) {
        if (!this.isQUICInitial(payload, length)) {
            return null;
        }
        
        for (let i = 0; i + 50 < length; i++) {
            if (payload[i] === 0x01) {  // Client Hello
                const result = SNIExtractor.extract(payload.subarray(i - 5), length - i + 5);
                if (result) return result;
            }
        }
        return null;
    }
}

class HTTPHostExtractor {
    static HTTP_METHODS = ["GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"];
    
    static isHTTPRequest(payload, length) {
        if (length < 4) return false;
        
        const prefix = payload.subarray(0, 4).toString('utf8');
        for (const method of this.HTTP_METHODS) {
            if (prefix === method) return true;
        }
        return false;
    }

    static extract(payload, length) {
        if (!this.isHTTPRequest(payload, length)) {
            return null;
        }
        
        const str = payload.toString('utf8', 0, Math.min(length, 1024)); // HTTP headers are usually at the top
        const match = str.match(/Host:\s*([^\r\n:]+)/i);
        if (match && match[1]) {
            return match[1].trim();
        }
        return null;
    }
}

class DNSExtractor {
    static isDNSQuery(payload, length) {
        if (length < 12) return false;
        
        const flags = payload[2];
        if (flags & 0x80) return false; // Response
        
        const qdcount = payload.readUInt16BE(4);
        if (qdcount === 0) return false;
        
        return true;
    }
    
    static extractQuery(payload, length) {
        if (!this.isDNSQuery(payload, length)) return null;
        
        let offset = 12;
        let domainParts = [];
        
        while (offset < length) {
            const labelLength = payload[offset];
            
            if (labelLength === 0) break; // End of domain name
            if (labelLength > 63) break; // Pointer or invalid
            
            offset++;
            if (offset + labelLength > length) break;
            
            domainParts.push(payload.subarray(offset, offset + labelLength).toString('utf8'));
            offset += labelLength;
        }
        
        return domainParts.length > 0 ? domainParts.join('.') : null;
    }
}

module.exports = {
    SNIExtractor,
    QUICSNIExtractor,
    HTTPHostExtractor,
    DNSExtractor
};
