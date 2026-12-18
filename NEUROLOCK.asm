; ==========================================================
;  NEURO-LOCK : Digital Fingerprint Security
;  8086 / TASM (16-bit DOS)  -  SHA-256  -  Text-mode GUI
; ==========================================================
.MODEL SMALL
.8086
JUMPS
.STACK 200h

ARR_LEN EQU 8

.DATA
default_data DB 1,2,3,4,5,6,7,8
original     DB 8 DUP(0)
current      DB 8 DUP(0)
trusted_fp   DB 32 DUP(0)
current_fp   DB 32 DUP(0)
created      DB 0
state        DB 0          ; 0=none 1=secure 2=unverified 3=alert
mouse_ok     DB 0
show_diff    DB 0

; ---------------- SHA-256 data ----------------
H0 DD 06A09E667h,0BB67AE85h,03C6EF372h,0A54FF53Ah
   DD 0510E527Fh,09B05688Ch,01F83D9ABh,05BE0CD19h
K  DD 0428A2F98h,071374491h,0B5C0FBCFh,0E9B5DBA5h,03956C25Bh,059F111F1h,0923F82A4h,0AB1C5ED5h
   DD 0D807AA98h,012835B01h,0243185BEh,0550C7DC3h,072BE5D74h,080DEB1FEh,09BDC06A7h,0C19BF174h
   DD 0E49B69C1h,0EFBE4786h,00FC19DC6h,0240CA1CCh,02DE92C6Fh,04A7484AAh,05CB0A9DCh,076F988DAh
   DD 0983E5152h,0A831C66Dh,0B00327C8h,0BF597FC7h,0C6E00BF3h,0D5A79147h,006CA6351h,014292967h
   DD 027B70A85h,02E1B2138h,04D2C6DFCh,053380D13h,0650A7354h,0766A0ABBh,081C2C92Eh,092722C85h
   DD 0A2BFE8A1h,0A81A664Bh,0C24B8B70h,0C76C51A3h,0D192E819h,0D6990624h,0F40E3585h,0106AA070h
   DD 019A4C116h,01E376C08h,02748774Ch,034B0BCB5h,0391C0CB3h,04ED8AA4Ah,05B9CCA4Fh,0682E6FF3h
   DD 0748F82EEh,078A5636Fh,084C87814h,08CC70208h,090BEFFFAh,0A4506CEBh,0BEF9A3F7h,0C67178F2h
HS    DD 8 DUP(0)
V     DD 8 DUP(0)          ; a b c d e f g h
W     DD 64 DUP(0)
BLOCK DB 64 DUP(0)
T1L   DW 0
T1H   DW 0
T2L   DW 0
T2H   DW 0
ACCL  DW 0
ACCH  DW 0
; rotate1, rotate2, rotate3/shift, third-is-shift
SIG0  DB 7,18,3,1
SIG1  DB 17,19,10,1
BIG0  DB 2,13,22,0
BIG1  DB 6,11,25,0

abc_text DB 'abc'
abc_hash DB 0BAh,078h,016h,0BFh,08Fh,001h,0CFh,0EAh,041h,041h,040h,0DEh,05Dh,0AEh,022h,023h
         DB 0B0h,003h,061h,0A3h,096h,017h,07Ah,09Ch,0B4h,010h,0FFh,061h,0F2h,000h,015h,0ADh

; ---------------- screen text ----------------
s_title   DB 'N E U R O - L O C K   ::   Digital Fingerprint Security',0
s_status  DB ' SYSTEM STATUS ',0
s_memory  DB ' PROTECTED MEMORY ',0
s_finger  DB ' SHA-256 FINGERPRINTS ',0
s_console DB ' CONSOLE ',0
s_trusted DB 'TRUSTED',0
s_current DB 'CURRENT',0
s_none    DB '     NOT PROTECTED  -  press 1     ',0
s_secure  DB '     [ OK ]  SYSTEM SECURE         ',0
s_unver   DB '     [ ? ]  NOT VERIFIED - press 4 ',0
s_alert   DB '     !!!  TAMPERING DETECTED  !!!  ',0
b1        DB ' 1 CREATE ',0
b2        DB ' 2 MONITOR ',0
b3        DB ' 3 TAMPER ',0
b4        DB ' 4 DETECT ',0
b5        DB ' 5 RECOVER ',0
b0        DB ' 0 EXIT ',0

m_ready   DB 'Ready. SHA-256 self test: PASS',0
m_testbad DB 'SHA-256 self test FAILED! Do not trust results.',0
m_nofp    DB 'Create the fingerprint first (option 1).',0
m_created DB 'Fingerprint created. Trusted copy saved.',0
m_monitor DB 'Memory scanned. Compare the two fingerprints above.',0
m_pos     DB 'Enter position (1-8):',0
m_val     DB 'Enter new value (0-9):',0
m_bad     DB 'Invalid input!',0
m_tamper  DB 'Data modified (tampering simulated).',0
m_safe    DB 'Fingerprint matches. Data is safe.',0
m_alert   DB 'Unauthorized change!  (position: original>new)',0
m_recover DB 'Original data restored and verified.',0
m_corrupt DB 'Backup is corrupted! Recovery refused.',0

.CODE
; ================= SHA-256 =================
; rotate DX:AX right by CL
ROTR32 PROC
    CMP CL, 16
    JB  RO1
    XCHG AX, DX
    SUB CL, 16
RO1: CMP CL, 0
    JE  RO2
    MOV BX, AX
    SHR BX, 1
    RCR DX, 1
    RCR AX, 1
    DEC CL
    JMP RO1
RO2: RET
ROTR32 ENDP

; SI -> source dword, DI -> parameter table ; result DX:AX
SIGMA PROC
    MOV AX, [SI]
    MOV DX, [SI+2]
    MOV CL, [DI]
    CALL ROTR32
    MOV ACCL, AX
    MOV ACCH, DX
    MOV AX, [SI]
    MOV DX, [SI+2]
    MOV CL, [DI+1]
    CALL ROTR32
    XOR ACCL, AX
    XOR ACCH, DX
    MOV AX, [SI]
    MOV DX, [SI+2]
    MOV CL, [DI+2]
    CMP BYTE PTR [DI+3], 1
    JE  SG1
    CALL ROTR32
    JMP SG3
SG1: SHR DX, 1
    RCR AX, 1
    DEC CL
    JNZ SG1
SG3: XOR AX, ACCL
    XOR DX, ACCH
    RET
SIGMA ENDP

; SI = message, CX = length (0..55), DI = 32-byte output
SHA256 PROC
    PUSH AX
    PUSH BX
    PUSH CX
    PUSH DX
    PUSH SI
    PUSH DI
    PUSH BP
    PUSH ES
    PUSH DI                 ; keep output address
    PUSH DS
    POP ES
    CLD

    ; build the padded 512-bit block
    PUSH CX
    PUSH SI
    LEA DI, BLOCK
    XOR AL, AL
    MOV CX, 64
    REP STOSB
    POP SI
    POP CX
    MOV AX, CX
    LEA DI, BLOCK
    REP MOVSB
    MOV BYTE PTR [DI], 80h
    SHL AX, 1
    SHL AX, 1
    SHL AX, 1               ; length in bits
    MOV BLOCK+62, AH
    MOV BLOCK+63, AL

    LEA SI, H0
    LEA DI, HS
    MOV CX, 16
    REP MOVSW
    LEA SI, H0
    LEA DI, V
    MOV CX, 16
    REP MOVSW

    ; W[0..15] (big endian)
    XOR SI, SI
SH1: MOV AX, WORD PTR BLOCK[SI]
    XCHG AL, AH
    MOV WORD PTR W[SI+2], AX
    MOV AX, WORD PTR BLOCK[SI+2]
    XCHG AL, AH
    MOV WORD PTR W[SI], AX
    ADD SI, 4
    CMP SI, 64
    JB  SH1

    ; W[16..63]
    MOV BP, 64              ; BP = i*4
SH2: LEA SI, W
    ADD SI, BP
    SUB SI, 60              ; W[i-15]
    LEA DI, SIG0
    CALL SIGMA
    MOV T1L, AX
    MOV T1H, DX
    LEA SI, W
    ADD SI, BP
    SUB SI, 8               ; W[i-2]
    LEA DI, SIG1
    CALL SIGMA
    ADD AX, T1L
    ADC DX, T1H
    MOV SI, BP
    ADD AX, WORD PTR W[SI-64]
    ADC DX, WORD PTR W[SI-62]
    ADD AX, WORD PTR W[SI-28]
    ADC DX, WORD PTR W[SI-26]
    MOV WORD PTR W[SI], AX
    MOV WORD PTR W[SI+2], DX
    ADD BP, 4
    CMP BP, 256
    JB  SH2

    ; 64 compression rounds
    XOR BP, BP
SH3: ; T1 = h + S1(e) + Ch(e,f,g) + K[i] + W[i]
    LEA SI, V+16
    LEA DI, BIG1
    CALL SIGMA
    ADD AX, WORD PTR V+28
    ADC DX, WORD PTR V+30
    MOV BX, WORD PTR V+20
    XOR BX, WORD PTR V+24
    AND BX, WORD PTR V+16
    XOR BX, WORD PTR V+24
    MOV CX, WORD PTR V+22
    XOR CX, WORD PTR V+26
    AND CX, WORD PTR V+18
    XOR CX, WORD PTR V+26
    ADD AX, BX
    ADC DX, CX
    MOV SI, BP
    ADD AX, WORD PTR K[SI]
    ADC DX, WORD PTR K[SI+2]
    ADD AX, WORD PTR W[SI]
    ADC DX, WORD PTR W[SI+2]
    MOV T1L, AX
    MOV T1H, DX

    ; T2 = S0(a) + Maj(a,b,c)
    LEA SI, V
    LEA DI, BIG0
    CALL SIGMA
    MOV T2L, AX
    MOV T2H, DX
    MOV BX, WORD PTR V
    OR  BX, WORD PTR V+4
    AND BX, WORD PTR V+8
    MOV CX, WORD PTR V
    AND CX, WORD PTR V+4
    OR  BX, CX
    MOV SI, WORD PTR V+2
    OR  SI, WORD PTR V+6
    AND SI, WORD PTR V+10
    MOV CX, WORD PTR V+2
    AND CX, WORD PTR V+6
    OR  SI, CX
    ADD T2L, BX
    ADC T2H, SI

    ; h=g g=f f=e e=d d=c c=b b=a
    MOV BX, 30
SH4: MOV AX, WORD PTR V[BX-4]
    MOV WORD PTR V[BX], AX
    SUB BX, 2
    CMP BX, 4
    JAE SH4
    MOV AX, T1L             ; e = d + T1
    MOV DX, T1H
    ADD WORD PTR V+16, AX
    ADC WORD PTR V+18, DX
    ADD AX, T2L             ; a = T1 + T2
    ADC DX, T2H
    MOV WORD PTR V, AX
    MOV WORD PTR V+2, DX

    ADD BP, 4
    CMP BP, 256
    JAE SH5
    JMP SH3

SH5: XOR SI, SI
SH6: MOV AX, WORD PTR V[SI]
    MOV DX, WORD PTR V[SI+2]
    ADD WORD PTR HS[SI], AX
    ADC WORD PTR HS[SI+2], DX
    ADD SI, 4
    CMP SI, 32
    JB  SH6

    ; store digest big endian
    POP DI
    XOR SI, SI
SH7: MOV AX, WORD PTR HS[SI+2]
    XCHG AL, AH
    MOV [DI], AX
    MOV AX, WORD PTR HS[SI]
    XCHG AL, AH
    MOV [DI+2], AX
    ADD DI, 4
    ADD SI, 4
    CMP SI, 32
    JB  SH7

    POP ES
    POP BP
    POP DI
    POP SI
    POP DX
    POP CX
    POP BX
    POP AX
    RET
SHA256 ENDP

; ================= GUI (ES = B800h) =================
; DH=row DL=col -> DI
POS PROC
    PUSH AX
    PUSH BX
    MOV AL, 80
    MUL DH
    XOR BX, BX
    MOV BL, DL
    ADD AX, BX
    SHL AX, 1
    MOV DI, AX
    POP BX
    POP AX
    RET
POS ENDP

; AL=char AH=colour CX=count
HLINE PROC
    PUSH CX
    PUSH DI
    CALL POS
    CLD
    REP STOSW
    POP DI
    POP CX
    RET
HLINE ENDP

; SI=text, AH=colour
PUTS PROC
    PUSH AX
    PUSH SI
    PUSH DI
    CALL POS
    CLD
PS1: LODSB
    CMP AL, 0
    JE  PS2
    STOSW
    JMP PS1
PS2: POP DI
    POP SI
    POP AX
    RET
PUTS ENDP

; DH=top DL=left BL=height BH=width AH=colour
BOX PROC
    PUSH AX
    PUSH CX
    PUSH DX
    PUSH BX
    XOR CX, CX
    MOV CL, BH
    MOV AL, 196
    CALL HLINE
    CALL POS
    MOV AL, 218
    MOV ES:[DI], AX
    ADD DI, CX
    ADD DI, CX
    MOV AL, 191
    MOV ES:[DI-2], AX
    SUB BL, 2
BX1: INC DH
    CALL POS
    MOV AL, 179
    MOV ES:[DI], AX
    ADD DI, CX
    ADD DI, CX
    MOV ES:[DI-2], AX
    DEC BL
    JNZ BX1
    INC DH
    MOV AL, 196
    CALL HLINE
    CALL POS
    MOV AL, 192
    MOV ES:[DI], AX
    ADD DI, CX
    ADD DI, CX
    MOV AL, 217
    MOV ES:[DI-2], AX
    POP BX
    POP DX
    POP CX
    POP AX
    RET
BOX ENDP

; AL as 2 hex digits at ES:DI
PUTHEX PROC
    PUSH BX
    PUSH CX
    MOV BL, AL
    MOV CL, 4
    SHR AL, CL
    CALL NIB
    MOV AL, BL
    AND AL, 0Fh
    CALL NIB
    POP CX
    POP BX
    RET
PUTHEX ENDP

NIB PROC
    ADD AL, '0'
    CMP AL, '9'
    JBE NB1
    ADD AL, 7
NB1: MOV ES:[DI], AX
    ADD DI, 2
    RET
NIB ENDP

; SI=hash, DH=first row, AH=colour
SHOWHASH PROC
    MOV DL, 14
    MOV BH, 2
HS1: CALL POS
    MOV CX, 16
HS2: MOV AL, [SI]
    CALL PUTHEX
    INC SI
    LOOP HS2
    INC DH
    DEC BH
    JNZ HS1
    RET
SHOWHASH ENDP

; SI=message, AH=colour
MSG PROC
    PUSH CX
    PUSH DX
    PUSH AX
    MOV DX, 1402h
    MOV AX, 0720h
    MOV CX, 76
    CALL HLINE
    MOV DH, 21
    CALL HLINE
    POP AX
    MOV DH, 20
    CALL PUTS
    POP DX
    POP CX
    RET
MSG ENDP

.DATA
shown    DB 0
BIG_T    DB '#   # ##### #   # ####   ###        #      ###   #### #   #',0
         DB '##  # #     #   # #   # #   #       #     #   # #     #  # ',0
         DB '# # # ####  #   # ####  #   # ##### #     #   # #     ###  ',0
         DB '#  ## #     #   # #  #  #   #       #     #   # #     #  # ',0
         DB '#   # #####  ###  #   #  ###        #####  ###   #### #   #',0
btn1     DB '1. CREATE',0
btn2     DB '2. MONITOR',0
btn3     DB '3. TAMPER',0
btn4     DB '4. DETECT',0
btn5     DB '5. RECOVER',0
btn0     DB '0. EXIT',0
s_hidden DB 'Hidden - press 2 (MONITOR) to view',0
s_foot   DB 'Secure Your Data  *  Trust the Fingerprint',0
.CODE

; one hash on one line: SI=hash, DH=row, AH=colour
HASHLINE PROC
    MOV DL, 12
    CALL POS
    MOV CX, 32
HL1: MOV AL, [SI]
    CALL PUTHEX
    INC SI
    LOOP HL1
    RET
HASHLINE ENDP

REFRESH PROC
    ; status
    MOV DX, 0702h
    MOV AX, 0720h
    MOV CX, 76
    CALL HLINE
    MOV AH, 0Ah
    LEA SI, s_none
    CMP state, 1
    JNE RF1
    MOV AH, 2Fh
    LEA SI, s_secure
RF1: CMP state, 2
    JNE RF2
    MOV AH, 6Eh
    LEA SI, s_unver
RF2: CMP state, 3
    JNE RF3
    MOV AH, 4Fh
    LEA SI, s_alert
RF3: MOV DX, 0716h
    CALL PUTS

    ; memory cells
    XOR BX, BX
    MOV DX, 0D05h
RF4: CALL POS
    MOV AL, BL
    ADD AL, '1'
    MOV AH, 08h
    MOV ES:[DI], AX
    MOV AL, ':'
    MOV ES:[DI+2], AX
    MOV AH, 30h
    CMP show_diff, 1
    JNE RF5
    MOV AL, current[BX]
    CMP AL, original[BX]
    JE  RF5
    MOV AH, 4Fh
RF5: MOV AL, ' '
    MOV ES:[DI+4], AX
    MOV ES:[DI+8], AX
    MOV AL, '-'
    CMP created, 1
    JNE RF7
    MOV AL, '*'
    CMP shown, 1
    JE  RF6
    CMP show_diff, 1
    JNE RF7
RF6: MOV AL, current[BX]
    ADD AL, '0'
RF7: MOV ES:[DI+6], AX
    ADD DL, 9
    INC BX
    CMP BX, ARR_LEN
    JB  RF4

    ; fingerprints
    MOV DX, 100Ch
    MOV AX, 0720h
    MOV CX, 66
    CALL HLINE
    MOV DH, 17
    CALL HLINE
    CMP created, 1
    JNE RF9
    CMP shown, 1
    JE  RF8
    CMP show_diff, 1
    JE  RF8
    LEA SI, s_hidden
    MOV AH, 08h
    MOV DX, 100Ch
    CALL PUTS
    MOV DH, 17
    CALL PUTS
    RET
RF8: LEA SI, current
    LEA DI, current_fp
    MOV CX, ARR_LEN
    CALL SHA256
    LEA SI, trusted_fp
    MOV DH, 16
    MOV AH, 0Bh
    CALL HASHLINE
    LEA SI, current_fp
    MOV DH, 17
    MOV AH, 0Bh
    CMP show_diff, 1        ; red only after DETECT
    JNE RF10
    MOV AH, 0Ch
RF10: CALL HASHLINE
RF9: RET
REFRESH ENDP

; 5 lines of art: SI=table, DL=col, AH=colour, BX=bytes per line
ART PROC
    MOV DH, 1
    MOV CX, 5
AR1: CALL PUTS
    ADD SI, BX
    INC DH
    LOOP AR1
    RET
ART ENDP

; button: DL=col, AH=colour
FRAME PROC
    MOV DH, 9
    MOV BX, 0D03h
    CALL BOX
    RET
FRAME ENDP

DRAW PROC
    MOV AX, 0720h
    XOR DI, DI
    MOV CX, 2000
    CLD
    REP STOSW
    MOV DX, 0000h
    MOV AX, 1F20h
    MOV CX, 80
    CALL HLINE
    MOV DL, 12
    LEA SI, s_title
    CALL PUTS

    ; big title
    LEA SI, BIG_T
    MOV DH, 1
DR1: MOV DL, 10
    CALL POS
    XOR CX, CX
DR2: LODSB
    CMP AL, 0
    JE  DR5
    MOV AH, 07h
    CMP CX, 36
    JB  DR3
    MOV AH, 03h
DR3: CMP AL, '#'
    JNE DR4
    MOV AL, 219
DR4: STOSW
    INC CX
    JMP DR2
DR5: INC DH
    CMP DH, 6
    JB  DR1

    ; panels
    MOV AH, 03h
    MOV DX, 0600h
    MOV BX, 5003h
    CALL BOX
    MOV DX, 0C00h
    CALL BOX
    MOV DX, 0F00h
    MOV BX, 5004h
    CALL BOX
    MOV DX, 1300h
    CALL BOX

    ; panel titles
    MOV AH, 0Bh
    MOV DX, 0602h
    LEA SI, s_status
    CALL PUTS
    MOV DH, 12
    LEA SI, s_memory
    CALL PUTS
    MOV DH, 15
    LEA SI, s_finger
    CALL PUTS
    MOV DH, 19
    LEA SI, s_console
    CALL PUTS

    ; buttons
    MOV AH, 08h
    MOV DL, 1
    CALL FRAME
    MOV DL, 14
    CALL FRAME
    MOV DL, 27
    CALL FRAME
    MOV DL, 40
    CALL FRAME
    MOV DL, 53
    CALL FRAME
    MOV DL, 66
    CALL FRAME
    MOV DH, 10
    MOV AH, 0Fh
    MOV DL, 3
    LEA SI, btn1
    CALL PUTS
    MOV DL, 16
    LEA SI, btn2
    CALL PUTS
    MOV DL, 29
    LEA SI, btn3
    CALL PUTS
    MOV DL, 42
    LEA SI, btn4
    CALL PUTS
    MOV DL, 55
    LEA SI, btn5
    CALL PUTS
    MOV AH, 0Ch
    MOV DL, 69
    LEA SI, btn0
    CALL PUTS

    MOV AH, 07h
    MOV DX, 1002h
    LEA SI, s_trusted
    CALL PUTS
    MOV DH, 17
    LEA SI, s_current
    CALL PUTS
    MOV AH, 08h
    MOV DX, 1713h
    LEA SI, s_foot
    CALL PUTS
    RET
DRAW ENDP

; keyboard only; key 2 reveals data, other operations hide it
GETKEY PROC
    MOV AH, 0
    INT 16h
    CMP AL, '2'
    JNE GK1
    MOV shown, 1
    RET
GK1: CMP AL, '1'
    JB  GK2
    CMP AL, '5'
    JA  GK2
    MOV shown, 0
GK2: RET
GETKEY ENDP

GETDIGIT PROC
    MOV AH, 0
    INT 16h
    RET
GETDIGIT ENDP

BEEP PROC
    MOV CX, 3
BP1: MOV DL, 7
    MOV AH, 2
    INT 21h
    LOOP BP1
    RET
BEEP ENDP

; ================= operations =================
CREATE_FP PROC
    PUSH ES
    PUSH DS
    POP ES
    CLD
    LEA SI, default_data
    LEA DI, original
    MOV CX, ARR_LEN
    REP MOVSB
    LEA SI, default_data
    LEA DI, current
    MOV CX, ARR_LEN
    REP MOVSB
    POP ES
    LEA SI, original
    LEA DI, trusted_fp
    MOV CX, ARR_LEN
    CALL SHA256
    MOV created, 1
    MOV state, 1
    MOV show_diff, 0
    CALL REFRESH
    LEA SI, m_created
    MOV AH, 0Ah
    CALL MSG
    RET
CREATE_FP ENDP

MONITOR PROC
    CALL REFRESH
    LEA SI, m_monitor
    MOV AH, 0Bh
    CALL MSG
    RET
MONITOR ENDP

TAMPER PROC
    LEA SI, m_pos
    MOV AH, 0Eh
    CALL MSG
    CALL GETDIGIT
    SUB AL, '1'
    CMP AL, ARR_LEN - 1
    JA  TM_BAD
    XOR BX, BX
    MOV BL, AL
    PUSH BX
    LEA SI, m_val
    MOV AH, 0Eh
    CALL MSG
    CALL GETDIGIT
    POP BX
    SUB AL, '0'
    CMP AL, 9
    JA  TM_BAD
    MOV current[BX], AL
    MOV state, 2
    MOV show_diff, 0
    CALL REFRESH
    LEA SI, m_tamper
    MOV AH, 0Eh
    CALL MSG
    RET
TM_BAD:
    LEA SI, m_bad
    MOV AH, 0Ch
    CALL MSG
    RET
TAMPER ENDP

DETECT PROC
    LEA SI, current
    LEA DI, current_fp
    MOV CX, ARR_LEN
    CALL SHA256
    PUSH ES
    PUSH DS
    POP ES
    LEA SI, current_fp
    LEA DI, trusted_fp
    MOV CX, 32
    CLD
    REPE CMPSB
    POP ES
    JNE DT_ALERT
    MOV state, 1
    MOV show_diff, 0
    CALL REFRESH
    LEA SI, m_safe
    MOV AH, 0Ah
    CALL MSG
    RET
DT_ALERT:
    MOV state, 3
    MOV show_diff, 1
    CALL REFRESH
    LEA SI, m_alert
    MOV AH, 0Ch
    CALL MSG
    XOR BX, BX
    MOV DX, 1502h
DT1: MOV AL, original[BX]
    CMP AL, current[BX]
    JE  DT2
    CALL POS
    MOV AH, 0Fh
    MOV AL, 'P'
    MOV ES:[DI], AX
    MOV AL, BL
    ADD AL, '1'
    MOV ES:[DI+2], AX
    MOV AL, ':'
    MOV ES:[DI+4], AX
    MOV AL, original[BX]
    ADD AL, '0'
    MOV ES:[DI+6], AX
    MOV AL, '>'
    MOV ES:[DI+8], AX
    MOV AL, current[BX]
    ADD AL, '0'
    MOV AH, 0Ch
    MOV ES:[DI+10], AX
    ADD DL, 8
DT2: INC BX
    CMP BX, ARR_LEN
    JB  DT1
    CALL BEEP
    RET
DETECT ENDP

RECOVER PROC
    ; backup must still match the trusted fingerprint
    LEA SI, original
    LEA DI, current_fp
    MOV CX, ARR_LEN
    CALL SHA256
    PUSH ES
    PUSH DS
    POP ES
    LEA SI, current_fp
    LEA DI, trusted_fp
    MOV CX, 32
    CLD
    REPE CMPSB
    JNE RC_BAD
    LEA SI, original
    LEA DI, current
    MOV CX, ARR_LEN
    REP MOVSB
    POP ES
    MOV state, 1
    MOV show_diff, 0
    CALL REFRESH
    LEA SI, m_recover
    MOV AH, 0Ah
    CALL MSG
    RET
RC_BAD:
    POP ES
    MOV state, 3
    CALL REFRESH
    LEA SI, m_corrupt
    MOV AH, 0Ch
    CALL MSG
    CALL BEEP
    RET
RECOVER ENDP

; ================= main =================
MAIN PROC
    MOV AX, @data
    MOV DS, AX
    MOV AX, 0003h
    INT 10h
    MOV AH, 1               ; hide cursor
    MOV CX, 2607h
    INT 10h
    MOV AX, 0B800h
    MOV ES, AX

    XOR AX, AX              ; mouse present?
    INT 33h
    CMP AX, 0
    JE  MN0
    MOV mouse_ok, 1
MN0: CALL DRAW
    CALL REFRESH

    ; SHA-256 self test with "abc"
    LEA SI, abc_text
    LEA DI, current_fp
    MOV CX, 3
    CALL SHA256
    PUSH ES
    PUSH DS
    POP ES
    LEA SI, current_fp
    LEA DI, abc_hash
    MOV CX, 32
    CLD
    REPE CMPSB
    POP ES
    LEA SI, m_ready
    MOV AH, 0Ah
    JE  MN1
    LEA SI, m_testbad
    MOV AH, 0Ch
MN1: CALL MSG

MENU:
    CALL GETKEY
    CMP AL, '0'
    JE  QUIT
    CMP AL, '1'
    JNE MN2
    CALL CREATE_FP
    JMP MENU
MN2: CMP AL, '2'
    JB  MENU
    CMP AL, '5'
    JA  MENU
    CMP created, 1
    JE  MN3
    LEA SI, m_nofp
    MOV AH, 0Eh
    CALL MSG
    JMP MENU
MN3: CMP AL, '2'
    JNE MN4
    CALL MONITOR
    JMP MENU
MN4: CMP AL, '3'
    JNE MN5
    CALL TAMPER
    JMP MENU
MN5: CMP AL, '4'
    JNE MN6
    CALL DETECT
    JMP MENU
MN6: CALL RECOVER
    JMP MENU
QUIT:
    MOV AX, 0003h
    INT 10h
    MOV AX, 4C00h
    INT 21h
MAIN ENDP
END MAIN