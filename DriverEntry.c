#include "StDefine.h"

ULONG64 GetSSDTAddress() {
    LONG Offest;
    ULONG64 SSDTaddr;
    ULONG64 dwKiServiceInternal;
    ULONG64 dwKiSystemServiceStart;
    UNICODE_STRING FunctionName = RTL_CONSTANT_STRING(L"ZwQuerySystemInformation");
    ULONG64 dwZwQuerySystemInformation = (ULONG64)MmGetSystemRoutineAddress(&FunctionName);
    DbgPrint("0x%p\n", dwZwQuerySystemInformation);
    for (ULONG64 Address = dwZwQuerySystemInformation; Address <= dwZwQuerySystemInformation + 0x19; Address++) {
        if (MmIsAddressValid(Address)) {
            if (*(PUCHAR)(Address) == 0xE9) {
                Offest = *(LONG*)(Address + 0x1);
                dwKiServiceInternal = Address + Offest + 0x5;
                DbgPrint("Get KiServiceInternal Address Success->0x%p\n", dwKiServiceInternal);
            }
        }
    }

    for (ULONG64 Addr = dwKiServiceInternal; Addr <= dwKiServiceInternal + 0x61; Addr++) {
        if (MmIsAddressValid(Addr)) {
            if (*(PUCHAR)(Addr) == 0x4C && *(PUCHAR)(Addr + 0x1) == 0x8D && *(PUCHAR)(Addr + 0x2) == 0x1D) {
                Offest = *(PLONG)(Addr + 0x3);
                dwKiSystemServiceStart = Addr + Offest + 0x7;
                /*
                nt!KiSystemServiceRepeat:
                fffff801`729d3a94 4c8d15e58d3b00  lea     r10,[nt!KeServiceDescriptorTable (fffff801`72d8c880)]
                fffff801`729d3a9b 4c8d1dde0f3a00  lea     r11,[nt!KeServiceDescriptorTableShadow (fffff801`72d74a80)]
                fffff801`729d3aa2 f7437880000000  test    dword ptr [rbx+78h],80h
                fffff801`729d3aa9 7413            je      nt!KiSystemServiceRepeat+0x2a (fffff801`729d3abe)
                */
                DbgPrint("KiSystemServiceStart Address Success - >0x%p\n", dwKiSystemServiceStart);
            }
        }
    }

    for (ULONG64 Addr = dwKiSystemServiceStart; Addr <= dwKiSystemServiceStart + 0x34; Addr++) {
        if (MmIsAddressValid(Addr)) {
            if (*(PUCHAR)(Addr) == 0x4C && *(PUCHAR)(Addr + 0x1) == 0x8D && *(PUCHAR)(Addr + 0x2) == 0x15) {
                Offest = *(PLONG)(Addr + 0x3);
                SSDTaddr = Addr + Offest + 0x7;
                DbgPrint("SSDT Table Address Success - >0x%p\n", SSDTaddr);
            }
        }
    }
    return SSDTaddr;
}

VOID Initxxxx()
{
    UCHAR strShellCode[36] = "\x48\x8B\xC1\x4C\x8D\x12\x8B\xF8\xC1\xEF\x07\x83\xE7\x20\x4E\x8B\x14\x17\x4D\x63\x1C\x82\x49\x8B\xC3\x49\xC1\xFB\x04\x4D\x03\xD3\x49\x8B\xC2\xC3";
    /*
    mov rax, rcx ;rcx=index
    lea r10,[rdx] ;rdx=ssdt
    mov edi,eax
    shr edi,7
    and edi,20h
    mov r10, qword ptr [r10+rdi]
    movsxd r11,dword ptr [r10+rax*4]
    mov rax,r11
    sar r11,4
    add r10,r11
    mov rax,r10
    ret
    */
    scfn = ExAllocatePool(NonPagedPool, 36);

    memcpy(scfn, strShellCode, 36);
}

ULONGLONG GetSSDTFunctionAddress64(ULONGLONG NtApiIndex)
{
    ULONGLONG ret = 0;
    ULONGLONG ssdt = GetSSDTAddress();
    if (scfn == NULL)
        Initxxxx();
    ret = scfn(NtApiIndex, ssdt);
    DbgPrint("Function Address - >0x%p\n", ret);
    return ret;
}

PVOID GetTragetProcessNtdll(PEPROCESS eProcess) {
    if (!MmIsAddressValid((PVOID)eProcess)) {
        DbgPrintEx(77,0,"[db]eProcess无效");
        return NULL;
    }
    PVOID lpNtdll = NULL;
    PPEB pPeb = PsGetProcessPeb(eProcess);
    KAPC_STATE kApcState = { 0 };
    KeStackAttachProcess((PKPROCESS)eProcess , &kApcState);
    do
    {
        if (!MmIsAddressValid((PVOID)pPeb)) {
            DbgPrintEx(77,0,"[db]进程PEB无效\n");
            break;
        }
        ULONG dwRet = 0;
        NTSTATUS status = MmCopyVirtualMemory(eProcess , pPeb, eProcess , pPeb , 8 , UserMode , &dwRet );
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(77,0,"[db]内存复制失败\n");
            break;
        }
        if (!MmIsAddressValid((PVOID)pPeb->Ldr)) {
            DbgPrintEx(77,0,"[db]Ldr Table内存无效\n");
            break;
        }
        status = MmCopyVirtualMemory(eProcess , pPeb->Ldr , eProcess , pPeb->Ldr , 8 , UserMode , &dwRet);
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(77, 0, "[db]Ldr Table内存复制失败\n");
            break;
        }
        UNICODE_STRING CmpDllName = RTL_CONSTANT_STRING(L"ntdll.dll");
        PLDR_DATA_TABLE_ENTRY pLdrTable = (PLDR_DATA_TABLE_ENTRY)&pPeb->Ldr->InLoadOrderModuleList;
        PLDR_DATA_TABLE_ENTRY pNext = (PLDR_DATA_TABLE_ENTRY)pLdrTable->InLoadOrderLinks.Flink;
        while (pNext != pLdrTable) {
            if (RtlEqualUnicodeString(&pNext->BaseDllName ,&CmpDllName , FALSE )) {
                DbgPrintEx(77,0,"[db]Dll Name->%wZ Dll Base->%p\n" , &pNext->BaseDllName , pNext->DllBase);
                lpNtdll = pNext->DllBase;
                break;
            }

            pNext = (PLDR_DATA_TABLE_ENTRY)pNext->InLoadOrderLinks.Flink;
        }
    } while (0);
    KeUnstackDetachProcess(&kApcState);

    return lpNtdll;
}

PVOID GetLdrLoadDllAddr(PVOID lpModuleBase) {
    ULONG64 dwAddress = 0;

    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)lpModuleBase;
    PIMAGE_NT_HEADERS64 pNtHeader = (PIMAGE_NT_HEADERS64)((ULONG64)pDosHeader + pDosHeader->e_lfanew);
    PIMAGE_DATA_DIRECTORY pData = (PIMAGE_DATA_DIRECTORY)(pNtHeader->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_EXPORT);
    PIMAGE_EXPORT_DIRECTORY pExport = (PIMAGE_EXPORT_DIRECTORY)((ULONG64)pDosHeader + pData->VirtualAddress);

    PULONG pFunTable = (PULONG)(pExport->AddressOfFunctions + (ULONG64)pDosHeader);
    PUSHORT  pOrdTable = (PUSHORT)(pExport->AddressOfNameOrdinals + (ULONG64)pDosHeader);
    PULONG pNameTable = (PULONG)(pExport->AddressOfNames + (ULONG64)pDosHeader);

    for (ULONG i = 0; i < pExport->NumberOfNames; i++) {
        PCHAR szNameBuffer = (PCHAR)(pNameTable[i] + (ULONG64)pDosHeader);
        if (!strcmp(szNameBuffer , "LdrLoadDll")) {
            dwAddress = (ULONG64)pDosHeader + pFunTable[pOrdTable[i]];
            DbgPrintEx(77,0,"[db]Function Address->%p\n" , dwAddress);
            break;
        }
    }
    return (PVOID)dwAddress;
}

NTSTATUS SetNtCreateThreadRemotEx(OUT PHANDLE ThreadHandle,IN ACCESS_MASK DesiredAccess,    IN PVOID ObjectAttributes,  IN HANDLE ProcessHandle,   IN PVOID StartAddress   ,
    IN PVOID Parameter,  IN ULONG Flags,   IN SIZE_T StackZeroBits,   IN SIZE_T SizeOfStackCommit,   IN SIZE_T SizeOfStackReserve,  OUT PVOID ByteBuffer) {
    p_NtCreateThreadEx =(LPFN_NTCREATETHREADEX) GetSSDTFunctionAddress64(0x84);
    if (!p_NtCreateThreadEx) {
        DbgPrintEx(77,0,"[db]函数地址获取失败\n");
        return STATUS_UNSUCCESSFUL;
    }

    PKTHREAD kThread = PsGetCurrentThread();
    PCHAR pPreviousMode = (PCHAR)kThread + 0x232;
    CHAR OldMode = *pPreviousMode;
    *pPreviousMode = KernelMode;

    NTSTATUS status = p_NtCreateThreadEx(ThreadHandle , DesiredAccess , ObjectAttributes , ProcessHandle , StartAddress , Parameter , Flags , StackZeroBits , SizeOfStackCommit , SizeOfStackReserve , ByteBuffer);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(77,0,"线程创建失败%p\n" ,status);
        return status;
    }
    *pPreviousMode = OldMode;
    return status;
}

NTSTATUS NtCreateTheadExRunner(IN PVOID BaseAddress, IN PVOID Parameter, IN ULONG Flags, IN BOOLEAN Wait, OUT PNTSTATUS ExitStatus) {
    HANDLE hThread = NULL;
    OBJECT_ATTRIBUTES ObAttribute = { 0 };
    InitializeObjectAttributes(&ObAttribute , NULL , OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE , NULL , NULL);
    NTSTATUS status = SetNtCreateThreadRemotEx(&hThread , THREAD_ALL_ACCESS ,&ObAttribute , ZwCurrentProcess() , BaseAddress , Parameter , Flags , NULL , 0x1000, 0x100000 , NULL);
    if (NT_SUCCESS(status) && Wait != FALSE) {
        LARGE_INTEGER Timeout = { 0 };
        Timeout.QuadPart = -(60ll * 10 * 1000 * 1000);
        status = ZwWaitForSingleObject(hThread, TRUE, &Timeout);
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(77,0,"[db]线程等待失败\n");
            return status;
        }

    }
    return status;
}

NTSTATUS ShellCodeRunner(PEPROCESS eProcess) {
    KAPC_STATE kApcState = { 0 };
    PVOID KernelBase = GetTragetProcessNtdll(eProcess);
    ULONG64 FunAddress = (ULONG64)GetLdrLoadDllAddr(KernelBase);
    if (!FunAddress) {
        return STATUS_UNSUCCESSFUL;
    }
    KeStackAttachProcess((PKPROCESS)eProcess , &kApcState);
    UCHAR Code[] = {
        0x48, 0x83, 0xEC, 0x28,                 // sub rsp, 0x28
        0x48, 0x31, 0xC9,                       // xor rcx, rcx
        0x48, 0x31, 0xD2,                       // xor rdx, rdx
        0x49, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,     // mov r8, ModuleFileName   offset +12
        0x49, 0xB9, 0, 0, 0, 0, 0, 0, 0, 0,     // mov r9, ModuleHandle     offset +28
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,     // mov rax, LdrLoadDll      offset +32
        0xFF, 0xD0,                             // call rax
        0x48, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0,     // mov rdx, COMPLETE_OFFSET offset +44
        0xC7, 0x02, 0x7E, 0x1E, 0x37, 0xC0,     // mov [rdx], CALL_COMPLETE 
        0x48, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0,     // mov rdx, STATUS_OFFSET   offset +60
        0x89, 0x02,                             // mov [rdx], eax
        0x48, 0x83, 0xC4, 0x28,                 // add rsp, 0x28
        0xC3                                    // ret
    };

    do {
        PCHAR pHandleMemory = NULL;
        SIZE_T dwSize = PAGE_SIZE*2;
        //__debugbreak();
        NTSTATUS status = ZwAllocateVirtualMemory(ZwCurrentProcess(), &pHandleMemory, 0, (ULONG64) & dwSize, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(77,0,"内存申请失败\n");
            break;
        }
        DbgPrintEx(77,0,"[db]Allocate Address->%p\n" , pHandleMemory);
        
        PUNICODE_STRING ModuleFileName = NULL;
        status = ZwAllocateVirtualMemory(ZwCurrentProcess(), &ModuleFileName, 0, (ULONG64)&dwSize, MEM_COMMIT, PAGE_EXECUTE_READWRITE);//RTL_CONSTANT_STRING(L"C:\\Users\\26433\\Desktop\\Dll18.dll");
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(77, 0, "内存申请失败\n");
            break;
        }
        *(PULONG64)(Code + 12) = (ULONG64)ModuleFileName;
        *(PULONG64)(Code + 28) = (ULONG64)pHandleMemory;
        *(PULONG64)(Code + 32) = FunAddress;
        *(PULONG64)(Code + 44) = (ULONG64)((PCHAR)pHandleMemory + 0x100);
        *(PULONG64)(Code + 60) = (ULONG64)((PCHAR)pHandleMemory + 0x200);
        memcpy((PCHAR)pHandleMemory+0x300 , Code , sizeof(Code));
        PVOID StAddr = (PVOID)((PCHAR)pHandleMemory + 0x300);
        status = NtCreateTheadExRunner(pHandleMemory+0x300, NULL , THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER , TRUE ,NULL );
        if (!NT_SUCCESS(status)) {
            break;
        }
    } while (0);
    KeUnstackDetachProcess(&kApcState);
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT pDriverObject) {

}

NTSTATUS DriverEntry(PDRIVER_OBJECT pDriverObject, PUNICODE_STRING Reg_Path) {
    pDriverObject->DriverUnload = DriverUnload;
    PEPROCESS eProcess = 0xffffd90da03394c0;
    ShellCodeRunner(eProcess);
    return STATUS_SUCCESS;
}