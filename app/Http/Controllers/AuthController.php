<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Firebase\JWT\JWT;

class AuthController extends Controller
{
    private function base64url_encode($data)
    {
        $base64 = base64_encode($data);
        $base64url = strtr($base64, '+/', '-_');
        return rtrim($base64url, '=');
    }

    private function sign($header, $payload, $secret)
    {
        $signature = hash_hmac('sha256', "$header.$payload", $secret, true);
        return $this->base64url_encode($signature);
    }

    private function jwt($header, $payload, $secret)
    {
        $header_json = json_encode($header);
        $payload_json = json_encode($payload);

        $header_base64 = $this->base64url_encode($header_json);
        $payload_base64 = $this->base64url_encode($payload_json);

        $signature = $this->sign($header_base64, $payload_base64, $secret);

        return "$header_base64.$payload_base64.$signature";
    }

    public function login(Request $request)
    {
        $email = $request->email;
        $password = $request->password;

        $user = User::where('email', $email)->first();

        if (!$user) {
            return response()->json([
                'status' => 'error',
                'message' => 'user not found'
            ], 404);
        }

        if (!Hash::check($password, $user->password)) {
            return response()->json([
                'status' => 'error',
                'message' => 'wrong password'
            ], 400);
        }

        // ✅ perbaikan di sini (pakai function jwt yang benar)
        $jwt = $this->jwt(
            [
                'alg' => 'HS256',
                'typ' => 'JWT'
            ],
            [
                'id' => $user->id
            ],
            'secret'
        );

        $user->token = $jwt;
        $user->save();

        return response()->json([
            'status' => 'success',
            'message' => 'login success',
            'data' => $user
        ], 200);
    }

    // ❌ function lama dihapus / diganti nama biar tidak bentrok
    protected function generateJWT($user)
    {
        $payload = [
            'iss' => 'laravel-jwt',
            'sub' => $user->id,
            'iat' => time(),
            'exp' => time() + 60 * 60
        ];

        return JWT::encode($payload, env('JWT_SECRET'), 'HS256');
    }
}
