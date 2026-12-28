<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class UserController
{
    public function show(Request $request, $id)
    {
        $name = $request->input('name');
        return htmlspecialchars($name);
    }

    public function login(Request $request)
    {
        return 'ok';
    }
}
