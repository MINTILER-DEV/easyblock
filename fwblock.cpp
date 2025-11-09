// fwblock.cpp
// Build (MSVC): cl /EHsc fwblock.cpp /link ole32.lib oleaut32.lib
// Run as admin:
//   fwblock.exe add "C:\full\path\to\app.exe"
//   fwblock.exe remove "C:\full\path\to\app.exe"
//   fwblock.exe list

#include <windows.h>
#include <iostream>
#include <string>
#include <cwchar>     // for wcscmp
#include <string.h>   // for string operations
#include <comdef.h>   // _bstr_t
#include <netfw.h>    // Windows Firewall API (in Windows SDK)
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

#ifndef NET_FW_IP_PROTOCOL_ANY
#define NET_FW_IP_PROTOCOL_ANY 256
#endif

using namespace std;

void PrintHrError(HRESULT hr, const char* msg) {
    _com_error err(hr);
    wcout << L"[error] " << msg << L" HRESULT=0x" << hex << hr << L" : " << err.ErrorMessage() << endl;
}

wstring MakeRuleName(const wstring& exePath, const wchar_t* suffix) {
    size_t pos = exePath.find_last_of(L"\\/");
    wstring file = (pos == wstring::npos) ? exePath : exePath.substr(pos + 1);
    return L"AutoBlock_" + file + L"_" + suffix;
}

bool AddBlockRule(INetFwPolicy2* pPolicy, const wstring& exePath, NET_FW_RULE_DIRECTION direction, const wstring& ruleName) {
    HRESULT hr;
    INetFwRule* pRule = nullptr;

    hr = CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule), (void**)&pRule);
    if (FAILED(hr) || !pRule) {
        PrintHrError(hr, "CoCreateInstance(NetFwRule) failed");
        return false;
    }

    _bstr_t bName(ruleName.c_str());
    _bstr_t bApp(exePath.c_str());
    _bstr_t bDesc(L"Auto-created block rule (fwblock)");

    pRule->put_Name(bName);
    pRule->put_ApplicationName(bApp);
    pRule->put_Description(bDesc);
    pRule->put_Action(NET_FW_ACTION_BLOCK);
    pRule->put_Enabled(VARIANT_TRUE);
    pRule->put_Direction(direction);
    pRule->put_Protocol(NET_FW_IP_PROTOCOL_ANY);
    pRule->put_Profiles(NET_FW_PROFILE2_ALL);

    INetFwRules* rules = nullptr;
    hr = pPolicy->get_Rules(&rules);
    if (FAILED(hr) || !rules) {
        PrintHrError(hr, "Failed to access firewall rules");
        pRule->Release();
        return false;
    }

    hr = rules->Add(pRule);
    rules->Release();
    pRule->Release();

    if (FAILED(hr)) {
        PrintHrError(hr, "Failed to add firewall rule");
        return false;
    }

    wcout << L"[ok] Added rule: " << ruleName << L" for " << exePath << endl;
    return true;
}

bool RemoveRuleByName(INetFwPolicy2* pPolicy, const wstring& ruleName) {
    INetFwRules* rules = nullptr;
    HRESULT hr = pPolicy->get_Rules(&rules);
    if (FAILED(hr) || !rules) {
        PrintHrError(hr, "Failed to access firewall rules");
        return false;
    }

    hr = rules->Remove(_bstr_t(ruleName.c_str()));
    rules->Release();

    if (FAILED(hr)) {
        PrintHrError(hr, "Failed to remove rule (maybe doesn't exist)");
        return false;
    }

    wcout << L"[ok] Removed rule: " << ruleName << endl;
    return true;
}

void ListAutoRules(INetFwPolicy2* pPolicy) {
    INetFwRules* rules = nullptr;
    HRESULT hr = pPolicy->get_Rules(&rules);
    if (FAILED(hr) || !rules) {
        PrintHrError(hr, "Failed to get firewall rules");
        return;
    }

    IUnknown* pUnk = nullptr;
    IEnumVARIANT* pEnum = nullptr;
    hr = rules->get__NewEnum(&pUnk);
    if (FAILED(hr) || !pUnk) {
        PrintHrError(hr, "Failed to get enumerator");
        rules->Release();
        return;
    }

    hr = pUnk->QueryInterface(__uuidof(IEnumVARIANT), (void**)&pEnum);
    pUnk->Release();
    if (FAILED(hr) || !pEnum) {
        PrintHrError(hr, "QueryInterface(IEnumVARIANT) failed");
        rules->Release();
        return;
    }

    VARIANT var;
    ULONG fetched = 0;
    VariantInit(&var);

    while (S_OK == pEnum->Next(1, &var, &fetched)) {
        if (var.vt == VT_DISPATCH && var.pdispVal) {
            INetFwRule* pRule = nullptr;
            hr = var.pdispVal->QueryInterface(__uuidof(INetFwRule), (void**)&pRule);
            if (SUCCEEDED(hr) && pRule) {
                BSTR bName = nullptr;
                BSTR bApp = nullptr;
                NET_FW_RULE_DIRECTION direction = NET_FW_RULE_DIR_IN;
                NET_FW_ACTION action = NET_FW_ACTION_ALLOW;

                pRule->get_Name(&bName);
                pRule->get_ApplicationName(&bApp);
                pRule->get_Direction(&direction);
                pRule->get_Action(&action);

                wstring name = bName ? wstring(bName) : L"";
                wstring app = bApp ? wstring(bApp) : L"";

                if (name.rfind(L"AutoBlock_", 0) == 0) {
                    wcout << L"Rule: " << name
                          << L"\n  App: " << app
                          << L"\n  Direction: " << (direction == NET_FW_RULE_DIR_IN ? L"IN" : L"OUT")
                          << L"\n  Action: " << (action == NET_FW_ACTION_BLOCK ? L"BLOCK" : L"ALLOW") << L"\n\n";
                }

                if (bName) SysFreeString(bName);
                if (bApp) SysFreeString(bApp);
                pRule->Release();
            }
        }
        VariantClear(&var);
    }

    pEnum->Release();
    rules->Release();
}

int wmain(int argc, wchar_t* argv[]) {
    if (argc < 2) {
        wcout << L"Usage:\n"
              << L"  fwblock.exe add \"C:\\path\\to\\app.exe\"\n"
              << L"  fwblock.exe remove \"C:\\path\\to\\app.exe\"\n"
              << L"  fwblock.exe list\n";
        return 1;
    }

    wstring cmd = argv[1];

    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) {
        PrintHrError(hr, "CoInitializeEx failed");
        return 1;
    }

    INetFwPolicy2* pPolicy = nullptr;
    hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                          __uuidof(INetFwPolicy2), (void**)&pPolicy);
    if (FAILED(hr) || !pPolicy) {
        PrintHrError(hr, "CoCreateInstance(NetFwPolicy2) failed");
        CoUninitialize();
        return 1;
    }

    if (wcscmp(cmd.c_str(), L"add") == 0) {
        if (argc < 3) {
            wcout << L"Missing exe path\n";
            pPolicy->Release();
            CoUninitialize();
            return 1;
        }
        wstring exePath = argv[2];
        wstring nameOut = MakeRuleName(exePath, L"Out");
        wstring nameIn = MakeRuleName(exePath, L"In");

        bool ok1 = AddBlockRule(pPolicy, exePath, NET_FW_RULE_DIR_OUT, nameOut);
        bool ok2 = AddBlockRule(pPolicy, exePath, NET_FW_RULE_DIR_IN, nameIn);

        pPolicy->Release();
        CoUninitialize();
        return (ok1 && ok2) ? 0 : 2;
    }
    else if (wcscmp(cmd.c_str(), L"remove") == 0) {
        if (argc < 3) {
            wcout << L"Missing exe path\n";
            pPolicy->Release();
            CoUninitialize();
            return 1;
        }
        wstring exePath = argv[2];
        wstring nameOut = MakeRuleName(exePath, L"Out");
        wstring nameIn = MakeRuleName(exePath, L"In");

        bool r1 = RemoveRuleByName(pPolicy, nameOut);
        bool r2 = RemoveRuleByName(pPolicy, nameIn);

        pPolicy->Release();
        CoUninitialize();
        return (r1 || r2) ? 0 : 3;
    }
    else if (wcscmp(cmd.c_str(), L"list") == 0) {
        ListAutoRules(pPolicy);
        pPolicy->Release();
        CoUninitialize();
        return 0;
    }
    else {
        wcout << L"Unknown command\n";
        pPolicy->Release();
        CoUninitialize();
        return 1;
    }
}
